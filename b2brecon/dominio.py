"""Normalização do alvo e descoberta do domínio registrável."""

from __future__ import annotations

import ipaddress
import re

from b2brecon._sufixos import CURINGAS, SUFIXOS

_ROTULO = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")

# Plataformas em que cada cliente recebe um subdomínio. O dono do domínio é a
# plataforma, então idade, titularidade e e-mail não dizem nada sobre o fornecedor.
PLATAFORMAS = frozenset(
    """
    azurewebsites.net blogspot.com carrd.co firebaseapp.com framer.app framer.website
    github.io gitlab.io godaddysites.com herokuapp.com lovable.app myshopify.com
    netlify.app notion.site onrender.com pages.dev replit.app squarespace.com surge.sh
    vercel.app web.app webflow.io weebly.com wixsite.com wordpress.com workers.dev
    """.split()
)

# Palavras que sugerem para que serve um subdomínio. "teste" tem prioridade: o painel
# de um ambiente de homologação é, antes de tudo, homologação.
_PAPEIS = {
    "teste": frozenset(
        """
        alpha beta demo dev develop development hml homol homolog homologacao lab preprod qa
        sandbox sbx stage staging stg test teste testes uat
        """.split()
    ),
    "administracao": frozenset(
        """
        adm admin administrador argocd bitbucket cpanel firewall fortigate git gitlab grafana
        intranet jenkins jira kibana nagios painel pgadmin phpmyadmin plesk portainer rdp remote
        remoto sonarqube traefik vpn webdisk webmail whm zabbix
        """.split()
    ),
}


class AlvoInvalido(ValueError):
    """O texto informado não é um domínio que possa ser consultado."""


def normalizar(entrada: str) -> str:
    """Aceita domínio ou URL e devolve só o host, em minúsculas e ASCII (punycode)."""
    texto = re.sub(r"^[a-z][a-z0-9+.-]*://", "", entrada.strip(), flags=re.IGNORECASE)
    texto = re.split(r"[/?#\\]", texto, maxsplit=1)[0].rsplit("@", 1)[-1]
    if not texto.startswith("["):
        texto = re.sub(r":\d*$", "", texto)
    texto = texto.rstrip(".").lower()

    try:
        ipaddress.ip_address(texto.strip("[]"))
    except ValueError:
        pass
    else:
        raise AlvoInvalido("informe um domínio, não um endereço IP")

    try:
        host = texto.encode("idna").decode("ascii")
    except UnicodeError:
        raise AlvoInvalido(f"domínio inválido: {entrada[:80]!r}") from None
    if not e_hostname(host) or "." not in host or host.rsplit(".", 1)[-1].isdigit():
        raise AlvoInvalido(f"domínio inválido: {entrada[:80]!r}")
    return host


def e_hostname(nome: str) -> bool:
    return len(nome) <= 253 and all(_ROTULO.fullmatch(r) for r in nome.split("."))


def _sufixo(host: str) -> str:
    partes = host.split(".")
    for i in range(len(partes)):
        candidato = ".".join(partes[i:])
        pai = ".".join(partes[i + 1 :])
        if candidato in SUFIXOS or candidato in PLATAFORMAS or pai in CURINGAS:
            return candidato
    return partes[-1]


def registravel(host: str) -> str:
    """Domínio que alguém registrou: `app.empresa.com.br` vira `empresa.com.br`."""
    sufixo = _sufixo(host)
    if host == sufixo:
        raise AlvoInvalido(f"{host} é um sufixo público, não o domínio de uma empresa")
    return host[: -len(sufixo) - 1].rsplit(".", 1)[-1] + "." + sufixo


def plataforma(host: str) -> str | None:
    """Nome da plataforma de hospedagem quando o alvo não tem domínio próprio."""
    sufixo = _sufixo(host)
    return sufixo if sufixo in PLATAFORMAS else None


def pertence(nome: str, dominio: str) -> bool:
    return nome == dominio or nome.endswith("." + dominio)


def classificar(nome: str, dominio: str) -> tuple[str | None, str]:
    """Função que o nome sugere e o ponto em que ela aparece.

    `api.hml.empresa.com.br` é ambiente de teste a partir de `hml.empresa.com.br`.
    """
    rotulos = nome[: -len(dominio) - 1].split(".")
    for papel, indicadas in _PAPEIS.items():
        raiz = dominio
        for rotulo in reversed(rotulos):
            raiz = f"{rotulo}.{raiz}"
            if indicadas & {re.sub(r"\d+$", "", p) for p in re.split(r"[-_]", rotulo)}:
                return papel, raiz
    return None, ""
