"""Registro do domínio por RDAP (RFC 9083), com WHOIS como alternativa."""

from __future__ import annotations

import re
from typing import Any

from b2brecon import cnpj
from b2brecon.coleta import Meios, ler_data
from b2brecon.modelo import Registro
from b2brecon.rede import ErroFonte, NaoEncontrado
from b2brecon.texto import limpar, mascarar_nome

BOOTSTRAP = "https://data.iana.org/rdap/dns.json"
# Atalho para os registros mais consultados; os demais vêm da lista da IANA.
_CONHECIDOS = {
    "br": "https://rdap.registro.br/",
    "com": "https://rdap.verisign.com/com/v1/",
    "net": "https://rdap.verisign.com/net/v1/",
}


def coletar(meios: Meios) -> Registro:
    dominio = meios.contexto.dominio
    try:
        servidor = _servidor(meios, dominio.rsplit(".", 1)[-1])
        dados = meios.fontes.json(f"{servidor}domain/{dominio}")
        if not isinstance(dados, dict) or not dados.get("events"):
            raise ErroFonte("RDAP sem os dados do domínio")
        return interpretar_rdap(dados, meios.mostrar_pessoais)
    except NaoEncontrado:
        raise NaoEncontrado("domínio não registrado, segundo o RDAP") from None
    except ErroFonte as erro_rdap:
        try:
            return interpretar_whois(meios.whois.consultar(dominio), meios.mostrar_pessoais)
        except ErroFonte as erro_whois:
            raise ErroFonte(f"RDAP: {erro_rdap}; {erro_whois}") from None


def _servidor(meios: Meios, tld: str) -> str:
    if tld in _CONHECIDOS:
        return _CONHECIDOS[tld]
    servicos = meios.fontes.json(BOOTSTRAP).get("services", [])
    for tlds, urls in servicos:
        if tld in tlds:
            for url in urls:
                if str(url).startswith("https://"):
                    return str(url).rstrip("/") + "/"
    raise ErroFonte(f"o registro .{tld} não oferece RDAP")


def _nome_vcard(entidade: dict[str, Any]) -> str:
    vcard = entidade.get("vcardArray") or []
    for campo in vcard[1] if len(vcard) > 1 else []:
        if len(campo) > 3 and campo[0] == "fn":
            return limpar(campo[3], 120)
    return ""


def interpretar_rdap(dados: dict[str, Any], mostrar_pessoais: bool = False) -> Registro:
    eventos = {
        str(e.get("eventAction", "")).lower(): ler_data(e.get("eventDate"))
        for e in dados.get("events") or []
    }
    registro = Registro(
        origem="RDAP",
        criado=eventos.get("registration"),
        expira=eventos.get("expiration"),
        alterado=eventos.get("last changed"),
        situacoes=[limpar(s, 60).lower() for s in dados.get("status") or []],
        delegacao_assinada=(dados.get("secureDNS") or {}).get("delegationSigned"),
    )
    for entidade in dados.get("entities") or []:
        papeis = entidade.get("roles") or []
        if "registrar" in papeis:
            registro.registrador = _nome_vcard(entidade) or None
        if "registrant" in papeis:
            documentos = {
                str(p.get("type", "")).lower(): str(p.get("identifier", ""))
                for p in entidade.get("publicIds") or []
            }
            _titular(registro, documentos, _nome_vcard(entidade), mostrar_pessoais)
    return registro


def _titular(
    registro: Registro, documentos: dict[str, str], nome: str, mostrar_pessoais: bool
) -> None:
    if cnpj.valido(documentos.get("cnpj", "")):
        registro.titular_tipo = "cnpj"
        registro.titular_cnpj = cnpj.normalizar(documentos["cnpj"])
        registro.titular_nome = nome or None
    elif documentos.get("cpf"):
        # O CPF nunca é guardado, nem mascarado: saber que é pessoa física basta.
        registro.titular_tipo = "cpf"
        registro.titular_nome = (nome if mostrar_pessoais else mascarar_nome(nome)) or None


_CAMPOS_WHOIS = {
    "criado": r"creation date|created(?: on)?|registered(?: on)?|registration (?:date|time)"
    r"|domain registration date|registered date",
    "expira": r"registry expiry date|(?:registrar registration )?expiration (?:date|time)"
    r"|expires(?: on)?|expiry date|paid-till|expire date|valid until",
    "alterado": r"updated date|changed|last updated(?: on)?|last modified|modified",
    "registrador": r"registrar(?: name)?",
}
_LINHA = r"^[ \t]*(?:{})[ \t]*:[ \t]*(\S.*?)[ \t]*$"


def interpretar_whois(texto: str, mostrar_pessoais: bool = False) -> Registro:
    def campo(nomes: str) -> list[str]:
        return re.findall(_LINHA.format(nomes), texto, re.IGNORECASE | re.MULTILINE)

    def data(nomes: str) -> str | None:
        # O registro.br acrescenta um comentário: "created: 20100101 #1234567".
        return next((d for d in (ler_data(v.split("#")[0]) for v in campo(nomes)) if d), None)

    registro = Registro(
        origem="WHOIS",
        criado=data(_CAMPOS_WHOIS["criado"]),
        expira=data(_CAMPOS_WHOIS["expira"]),
        alterado=data(_CAMPOS_WHOIS["alterado"]),
        registrador=limpar(next(iter(campo(_CAMPOS_WHOIS["registrador"])), ""), 80) or None,
        # Muitos registros põem o endereço da explicação ao lado: "clientHold https://...".
        situacoes=[
            _separar(limpar(re.split(r"\s+\(?https?:", v)[0], 60))
            for v in campo(r"(?:domain )?status")
        ],
    )
    if not (registro.criado or registro.expira):
        raise ErroFonte("WHOIS sem as datas do domínio")
    documento = next(iter(campo("ownerid")), "")
    if documento:
        tipo = "cnpj" if len(cnpj.normalizar(documento)) == 14 else "cpf"
        nome = limpar(next(iter(campo("owner")), ""), 120)
        _titular(registro, {tipo: documento}, nome, mostrar_pessoais)
    return registro


def _separar(situacao: str) -> str:
    """Iguala WHOIS e RDAP: "clientTransferProhibited" vira "client transfer prohibited"."""
    return re.sub(r"(?<=[a-z])(?=[A-Z])", " ", situacao).lower()
