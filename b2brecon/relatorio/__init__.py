"""Conteúdo comum aos formatos de relatório."""

from __future__ import annotations

from datetime import datetime
from urllib.parse import urlsplit

from b2brecon import cnpj
from b2brecon.dominio import pertence
from b2brecon.modelo import Dossie, Empresa, Severidade, Situacao, Superficie
from b2brecon.risco import COBERTURA_MINIMA
from b2brecon.texto import data_br, dinheiro, duracao, enumerar

AVISO = (
    "Levantamento automático de fontes públicas. O índice serve para priorizar e comparar "
    "fornecedores. Não substitui análise jurídica, contábil nem teste de segurança autorizado."
)
AVISO_DEMONSTRACAO = "Demonstração: empresa, domínio e dados são fictícios."

SITUACAO_FONTE = {"ok": "respondeu", "erro": "falhou", "vazia": "sem registro", "pulada": "pulada"}


def quando(dossie: Dossie) -> str:
    return datetime.fromisoformat(dossie.gerado_em).strftime("%d/%m/%Y às %H:%M")


def modo(dossie: Dossie) -> str:
    return "ativo" if dossie.contexto.ativo else "passivo"


def contagem(dossie: Dossie) -> str:
    """Resumo dos achados por gravidade: "2 altos, 3 médios e 4 baixos"."""
    nomes = {
        Severidade.CRITICA: ("crítico", "críticos"),
        Severidade.ALTA: ("alto", "altos"),
        Severidade.MEDIA: ("médio", "médios"),
        Severidade.BAIXA: ("baixo", "baixos"),
        Severidade.INFO: ("informativo", "informativos"),
    }
    partes = []
    for severidade, (singular, plural) in nomes.items():
        n = sum(v.severidade is severidade for v in dossie.achados)
        if n:
            partes.append(f"{n} {singular if n == 1 else plural}")
    return enumerar(partes, 5) or "nenhum"


def principais(dossie: Dossie) -> str:
    """Os três achados que mais explicam o nível de risco."""
    titulos = [v.titulo for v in dossie.achados if v.severidade >= Severidade.MEDIA]
    return "; ".join(titulos[:3])


def ressalva(dossie: Dossie) -> str:
    """O que falta para poder concluir, para ninguém ler silêncio como aprovação."""
    avisos = []
    if not dossie.fatos.empresa:
        if dossie.fatos.cnpj_consultado:
            avisos.append("A Receita não confirmou o CNPJ, então a empresa não foi avaliada.")
        else:
            avisos.append("Falta saber qual é a empresa. Informe o CNPJ com --cnpj.")
    if not dossie.contexto.dominio:
        avisos.append("O site da empresa não foi achado: domínio, e-mail e DNS ficaram de fora.")
        avisos.append("Se souber o endereço, informe junto com --cnpj.")
    elif dossie.cobertura < COBERTURA_MINIMA:
        avisos.append(f"Só {dossie.cobertura}% das verificações tiveram resposta.")
    if dossie.cobertura < COBERTURA_MINIMA and any(f.situacao == "erro" for f in dossie.fontes):
        avisos.append("Algumas fontes falharam: rode de novo antes de concluir.")
    return " ".join(avisos)


def _porte(porte: str) -> str:
    # "DEMAIS" é quem não se declarou ME nem EPP; não diz nada sobre o tamanho.
    return "Demais (nem ME nem EPP)" if porte.upper() == "DEMAIS" else porte.capitalize()


def _capital(empresa: Empresa) -> str:
    if not empresa.tem_capital:
        return "não se aplica"
    return "" if empresa.capital is None else dinheiro(empresa.capital)


def _subdominios(s: Superficie) -> str:
    if not s.total:
        oculto = ", que são curinga" if s.certificado_curinga else ""
        return f"nenhum nos certificados públicos{oculto}"
    partes = [f"{s.total} em certificados"]
    if s.analisados < s.total:
        partes.append(f"{s.analisados} analisados")
    partes.append(f"{sum(not x.cobre for x in s.ativos)} com registro no DNS")
    cobertos = sum(len(x.cobre) for x in s.ativos)
    if cobertos:
        partes.append(f"{cobertos} só por curinga")
    return enumerar(partes) + (" (lista parcial)" if s.parcial else "")


def identidade(dossie: Dossie) -> list[tuple[str, str]]:
    """Dados cadastrais e técnicos do fornecedor, na ordem em que interessam."""
    f, campos = dossie.fatos, []
    hoje = datetime.fromisoformat(dossie.gerado_em).date()

    def idade(iso: str | None) -> str:
        if not iso:
            return "não informada"
        return f"{data_br(iso)}, há {duracao((hoje - datetime.fromisoformat(iso).date()).days)}"

    if f.empresa:
        e = f.empresa
        campos += [
            ("Razão social", e.razao_social),
            ("Nome fantasia", e.nome_fantasia),
            ("CNPJ", cnpj.formatar(e.cnpj) + ("" if e.matriz else " (filial)")),
            ("Situação cadastral", e.situacao.capitalize()),
            ("Abertura", idade(e.abertura)),
            ("Natureza jurídica", e.natureza),
            ("Capital social", _capital(e)),
            ("Porte", "Microempreendedor individual (MEI)" if e.mei else _porte(e.porte)),
            ("Município", f"{e.municipio.title()}/{e.uf}" if e.municipio else ""),
            ("Atividade principal", e.atividade),
            (
                "Sócios e administradores",
                enumerar([f"{s.nome} ({s.qualificacao})" for s in e.socios], 4),
            ),
        ]
    if f.registro:
        r = f.registro
        titular = {"cnpj": "Pessoa jurídica", "cpf": "Pessoa física"}.get(r.titular_tipo or "", "")
        if titular and r.titular_nome:
            titular += f": {r.titular_nome}"
        campos += [
            ("Domínio criado", idade(r.criado)),
            ("Titular do domínio", titular),
            ("Registrador", r.registrador or ""),
        ]
    if f.email:
        campos.append(("Serviço de e-mail", f.email.provedor or ""))
    if f.web:
        final = urlsplit(f.web.url_final).hostname or ""
        if not pertence(final, dossie.contexto.dominio):
            campos.append(("O site redireciona para", final))
        campos.append(("Título do site", f.web.titulo))
    redes = [ip.cdn or ip.rede for ip in f.ips if f.dns and ip.endereco in f.dns.ipv4 + f.dns.ipv6]
    campos.append(("Rede do site", enumerar(list(dict.fromkeys(filter(None, redes))), 3)))
    if f.superficie:
        campos.append(("Subdomínios", _subdominios(f.superficie)))
    if f.github:
        g = f.github
        proprios = "1 repositório próprio" if g.proprios == 1 else f"{g.proprios} próprios"
        campos.append(("GitHub", f"{g.usuario} ({g.tipo}), {proprios} de {g.repositorios}"))
    campos.append(("Fornecedores do fornecedor", enumerar(f.quartas_partes, 8)))
    return [(rotulo, valor) for rotulo, valor in campos if valor]


def pendencias(dossie: Dossie) -> list[tuple[str, list[tuple[str, str]]]]:
    """O que não teve veredito: seções com pares (motivo, verificações afetadas)."""
    secoes = []
    for titulo, situacao in (
        ("Sem resposta", Situacao.INCONCLUSIVA),
        ("Não verificado nesta execução", Situacao.PULADA),
    ):
        grupos: dict[str, list[str]] = {}
        for v in dossie.com_situacao(situacao):
            grupos.setdefault(v.evidencia, []).append(v.titulo)
        if grupos:
            secoes.append((titulo, [(m, _afetadas(titulos)) for m, titulos in grupos.items()]))
    return secoes


def _afetadas(titulos: list[str]) -> str:
    return enumerar(titulos, 20) if len(titulos) <= 20 else f"{len(titulos)} verificações"
