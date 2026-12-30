"""Compara o dossiê atual com um anterior.

O cuidado principal é não confundir "sumiu" com "não consegui ver". Se uma fonte
falhou em qualquer uma das duas execuções, o que depende dela não entra na comparação.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from b2brecon import ESQUEMA
from b2brecon.modelo import Dossie
from b2brecon.texto import data_br, limpar

_CONCLUSIVAS = ("ok", "falha")
# Estas regras dependem da lista de subdomínios.
_LEEM_SUBDOMINIOS = {"DNS-04", "DNS-05", "DNS-06", "DNS-07", "DNS-08"}


class ComparacaoInvalida(ValueError):
    """O arquivo anterior não serve de base para este alvo."""


@dataclass
class Mudanca:
    tipo: str  # "piorou", "melhorou" ou "mudou"
    texto: str
    regra: str = ""
    severidade: str = "info"


@dataclass
class Comparacao:
    anterior_em: str
    indice_anterior: int
    mudancas: list[Mudanca] = field(default_factory=list)

    def para_json(self) -> dict[str, Any]:
        return asdict(self)


def comparar(anterior: Any, atual: Dossie) -> Comparacao:
    if not isinstance(anterior, dict) or not isinstance(anterior.get("verificacoes"), list):
        raise ComparacaoInvalida("o arquivo não é um dossiê em JSON desta ferramenta")
    if anterior.get("esquema") != ESQUEMA:
        raise ComparacaoInvalida(
            f"o arquivo usa o formato {limpar(anterior.get('esquema'), 10) or '?'}, "
            f"e esta versão lê o formato {ESQUEMA}"
        )
    novo = atual.para_json()
    if not _mesmo_fornecedor(anterior, novo):
        alvo = limpar((anterior.get("contexto") or {}).get("alvo"), 80) or "sem alvo"
        raise ComparacaoInvalida(f"o arquivo é de outro fornecedor ({alvo})")

    resultado = Comparacao(
        anterior_em=limpar(anterior.get("gerado_em"), 40),
        indice_anterior=int(anterior.get("indice") or 0),
    )
    resultado.mudancas = _verificacoes(anterior, novo) + _fatos(anterior, novo)
    return resultado


def _mesmo_fornecedor(anterior: dict[str, Any], novo: dict[str, Any]) -> bool:
    """Compara o domínio ou, quando um dos dois só tem o CNPJ, o CNPJ."""
    antes, agora = ((d.get("contexto") or {}).get("dominio") for d in (anterior, novo))
    if not (antes and agora):
        antes, agora = (_pegar(d, "cnpj_consultado") for d in (anterior, novo))
    return bool(antes) and antes == agora


_ORDEM = ("info", "baixa", "media", "alta", "critica")


def _peso(verificacao: dict[str, Any]) -> int:
    """0 quando está tudo certo; de 1 (informativa) a 5 (crítica) quando há falha."""
    if verificacao["situacao"] == "ok":
        return 0
    return 1 + _ORDEM.index(verificacao["severidade"])


def _verificacoes(anterior: dict[str, Any], novo: dict[str, Any]) -> list[Mudanca]:
    antigas = {v["id"]: v for v in anterior["verificacoes"] if v["situacao"] in _CONCLUSIVAS}
    if _subdominios(anterior) is None or _subdominios(novo) is None:
        antigas = {k: v for k, v in antigas.items() if k not in _LEEM_SUBDOMINIOS}
    mudancas = []
    for v in novo["verificacoes"]:
        antiga = antigas.get(v["id"])
        if antiga is None or v["situacao"] not in _CONCLUSIVAS:
            continue
        diferenca = _peso(v) - _peso(antiga)
        if diferenca:
            tipo = "piorou" if diferenca > 0 else "melhorou"
            texto = f"{v['titulo']}: {v['evidencia']}"
            mudancas.append(Mudanca(tipo, texto, v["id"], v["severidade"]))
    return sorted(mudancas, key=lambda m: (m.tipo != "piorou", -_ORDEM.index(m.severidade)))


def _pegar(dossie: dict[str, Any], *caminho: str) -> Any:
    valor: Any = dossie.get("fatos")
    for chave in caminho:
        if not isinstance(valor, dict):
            return None
        valor = valor.get(chave)
    return valor


# Listas em que entrada e saída de itens importam. O último campo é a fonte que precisa
# ter respondido nas duas execuções.
_LISTAS: tuple[tuple[str, tuple[str, ...], str], ...] = (
    ("servidores de nomes", ("dns", "ns"), "dns"),
    ("servidores de e-mail", ("dns", "mx"), "dns"),
    ("fornecedores do fornecedor", ("quartas_partes",), "email"),
)
_VALORES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Titular do domínio", ("registro", "titular_cnpj")),
    ("Registrador", ("registro", "registrador")),
    ("Razão social", ("empresa", "razao_social")),
    ("Política DMARC", ("email", "dmarc", "efetiva")),
    ("Emissor do certificado", ("web", "tls_emissor")),
)


def _fatos(anterior: dict[str, Any], novo: dict[str, Any]) -> list[Mudanca]:
    mudancas = []
    antes, depois = _subdominios(anterior), _subdominios(novo)
    if antes is not None and depois is not None:
        mudancas += _diferenca("subdomínios ativos", antes, depois)
    for nome, caminho, fonte in _LISTAS:
        listas = _pegar(anterior, *caminho), _pegar(novo, *caminho)
        responderam = _pegar(anterior, fonte) and _pegar(novo, fonte)
        if responderam and all(isinstance(x, list) for x in listas):
            mudancas += _diferenca(nome, set(map(str, listas[0])), set(map(str, listas[1])))
    for nome, caminho in _VALORES:
        velho, atual = _pegar(anterior, *caminho), _pegar(novo, *caminho)
        if velho and atual and velho != atual:
            mudancas.append(Mudanca("mudou", f"{nome}: de {limpar(velho, 120)} para {atual}."))
    velho, atual = _pegar(anterior, "registro", "expira"), _pegar(novo, "registro", "expira")
    if velho and atual and velho != atual:
        texto = f"Vencimento do domínio: de {data_br(velho)} para {data_br(atual)}."
        mudancas.append(Mudanca("mudou", texto))
    return mudancas


def _subdominios(dossie: dict[str, Any]) -> set[str] | None:
    """Nomes ativos. Lista parcial não serve: o que falta nela pode só não ter sido visto."""
    superficie = _pegar(dossie, "superficie")
    if not isinstance(superficie, dict) or superficie.get("parcial", True):
        return None
    return {str(s["nome"]) for s in superficie.get("ativos") or []}


def _diferenca(nome: str, antes: set[str], depois: set[str]) -> list[Mudanca]:
    mudancas = []
    for rotulo, itens in (("Novos", depois - antes), ("Removidos", antes - depois)):
        if itens:
            lista = ", ".join(limpar(i, 120) for i in sorted(itens)[:10])
            sobra = f" e mais {len(itens) - 10}" if len(itens) > 10 else ""
            mudancas.append(Mudanca("mudou", f"{rotulo} {nome}: {lista}{sobra}."))
    return mudancas
