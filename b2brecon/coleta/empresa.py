"""Cadastro da empresa na Receita Federal e sanções no Portal da Transparência."""

from __future__ import annotations

import re
from typing import Any

from b2brecon import cnpj as doc
from b2brecon.coleta import Meios, ler_data
from b2brecon.modelo import Empresa, Sancao, Socio
from b2brecon.rede import ErroFonte, NaoEncontrado
from b2brecon.texto import limpar, mascarar_nome

# As duas usam a mesma base aberta da Receita e o mesmo formato de resposta.
_ESPELHOS = (
    "https://brasilapi.com.br/api/cnpj/v1/{}",
    "https://minhareceita.org/{}",
)
_TRANSPARENCIA = "https://api.portaldatransparencia.gov.br/api-de-dados/{}"


def coletar(meios: Meios, cnpj: str) -> Empresa:
    erros = []
    ausencias = 0
    for espelho in _ESPELHOS:
        try:
            dados = meios.fontes.json(espelho.format(cnpj))
            if not isinstance(dados, dict) or not dados.get("razao_social"):
                raise ErroFonte("resposta sem os dados da empresa")
            return interpretar(dados, cnpj, meios.mostrar_pessoais)
        except NaoEncontrado as erro:
            ausencias += 1
            erros.append(str(erro))
        except ErroFonte as erro:
            erros.append(str(erro))
    if ausencias == len(_ESPELHOS):
        raise NaoEncontrado(
            f"CNPJ {doc.formatar(cnpj)} não consta na base aberta da Receita "
            "(empresas recentes demoram até a próxima atualização mensal)"
        )
    raise ErroFonte("; ".join(dict.fromkeys(erros)))


def interpretar(dados: dict[str, Any], cnpj: str, mostrar_pessoais: bool = False) -> Empresa:
    def texto(chave: str) -> str:
        return limpar(dados.get(chave), 160)

    try:
        capital: float | None = float(dados["capital_social"])
    except (KeyError, TypeError, ValueError):
        capital = None
    codigo = str(dados.get("codigo_natureza_juridica") or "")

    socios = []
    for s in dados.get("qsa") or []:
        # 1 é pessoa jurídica; 2, pessoa física; 3, estrangeiro.
        fisica = s.get("identificador_de_socio") != 1
        nome = limpar(s.get("nome_socio"), 120)
        socios.append(
            Socio(
                nome=mascarar_nome(nome) if fisica and not mostrar_pessoais else nome,
                qualificacao=limpar(s.get("qualificacao_socio"), 80),
                entrada=ler_data(s.get("data_entrada_sociedade")),
                pessoa_fisica=fisica,
            )
        )

    email = texto("email").lower()
    return Empresa(
        cnpj=cnpj,
        razao_social=texto("razao_social"),
        nome_fantasia=texto("nome_fantasia"),
        situacao=texto("descricao_situacao_cadastral").upper(),
        situacao_desde=ler_data(dados.get("data_situacao_cadastral")),
        situacao_motivo=texto("descricao_motivo_situacao_cadastral"),
        situacao_especial=texto("situacao_especial"),
        abertura=ler_data(dados.get("data_inicio_atividade")),
        capital=capital,
        porte=texto("porte"),
        natureza=texto("natureza_juridica"),
        atividade=texto("cnae_fiscal_descricao"),
        municipio=texto("municipio"),
        uf=texto("uf"),
        mei=dados.get("opcao_pelo_mei") is True,
        matriz=dados.get("identificador_matriz_filial") != 2,
        dominio_email=email.rsplit("@", 1)[1] if "@" in email else None,
        natureza_codigo=int(codigo) if re.fullmatch(r"\d{4}", codigo) else None,
        socios=socios,
    )


def coletar_sancoes(meios: Meios, cnpj: str) -> list[Sancao]:
    """Consulta CEIS (inidôneas e suspensas) e CNEP (Lei Anticorrupção)."""
    cabecalhos = {"Accept": "application/json", "chave-api-dados": meios.token_transparencia}
    sancoes: list[Sancao] = []
    for cadastro in ("ceis", "cnep"):
        url = _TRANSPARENCIA.format(cadastro) + f"?codigoSancionado={cnpj}&pagina=1"
        try:
            registros = meios.fontes.json(url, cabecalhos=cabecalhos)
        except ErroFonte as erro:
            if "HTTP 401" in str(erro) or "HTTP 403" in str(erro):
                raise ErroFonte("chave do Portal da Transparência recusada") from None
            raise
        if not isinstance(registros, list):
            raise ErroFonte("resposta inesperada do Portal da Transparência")
        for r in registros:
            # Se a API ignorar o filtro, ela devolve a lista geral. Acusar a empresa
            # errada seria grave, então cada registro precisa trazer o CNPJ consultado.
            if cnpj[:8] in {doc.raiz(c) for c in _documentos(r)}:
                sancoes.append(
                    Sancao(
                        cadastro=cadastro.upper(),
                        tipo=limpar((r.get("tipoSancao") or {}).get("descricaoResumida"), 160),
                        orgao=limpar((r.get("orgaoSancionador") or {}).get("nome"), 160),
                        inicio=ler_data(r.get("dataInicioSancao")),
                        fim=ler_data(r.get("dataFimSancao")),
                    )
                )
    return sancoes


def _documentos(registro: dict[str, Any]) -> list[str]:
    sancionado = registro.get("sancionado") or {}
    pessoa = registro.get("pessoa") or {}
    campos = (sancionado.get("codigoFormatado"), pessoa.get("cnpjFormatado"))
    return [c for c in campos if isinstance(c, str) and re.search(r"[0-9A-Z]", c)]
