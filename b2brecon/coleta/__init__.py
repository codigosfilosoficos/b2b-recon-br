"""Coletores: cada módulo consulta uma fonte e devolve fatos, sem julgar nada."""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from datetime import date, datetime, timedelta, timezone

from b2brecon.dns import Resolvedor
from b2brecon.modelo import Contexto
from b2brecon.rede import ClienteAlvo, ClienteFontes
from b2brecon.whois import ClienteWhois


@dataclass
class Meios:
    """Tudo o que um coletor precisa para trabalhar. Os testes trocam os clientes."""

    contexto: Contexto
    fontes: ClienteFontes
    dns: Resolvedor
    alvo: ClienteAlvo
    whois: ClienteWhois
    agora: datetime
    mostrar_pessoais: bool = False
    token_transparencia: str = ""
    usuario_github: str = ""
    seletores_dkim: tuple[str, ...] = field(default=())

    def com_site(self, site: str) -> Meios:
        """Os mesmos meios, apontados para outro site."""
        return replace(self, contexto=replace(self.contexto, alvo=site, dominio=site))


_FORMATOS = (
    "%Y-%m-%d",
    "%Y%m%d",
    "%d/%m/%Y",
    "%d.%m.%Y",
    "%d-%m-%Y",
    "%Y/%m/%d",
    "%Y.%m.%d",
    "%d-%b-%Y",
    "%d %b %Y",
    "%d %B %Y",
    "%B %d %Y",
)
_COM_HORA = re.compile(r"(\d{4}-\d{2}-\d{2})[T ]\d{2}:\d{2}(?::\d{2})?")


def ler_data(valor: object) -> str | None:
    """Converte os formatos de data das fontes para ISO 8601, no fuso UTC."""
    texto = str(valor or "").strip()
    if not texto:
        return None
    if _COM_HORA.match(texto):
        try:
            momento = datetime.fromisoformat(re.sub(r"(\.\d+)?Z$", "+00:00", texto))
        except ValueError:
            texto = texto[:10]
        else:
            if momento.tzinfo:
                momento = momento.astimezone(timezone.utc)
            return momento.date().isoformat()
    candidatos = (texto, texto.split("T")[0], texto.split()[0], " ".join(texto.split()[:3]))
    for candidato in dict.fromkeys(c.replace(",", "") for c in candidatos):
        for formato in _FORMATOS:
            try:
                lida = datetime.strptime(candidato, formato).date()
            except ValueError:
                continue
            return lida.isoformat() if lida.year >= 1900 else None
    return None


def dias_desde(iso: str | None, agora: datetime) -> int | None:
    """Dias passados desde a data; negativo quando ela está no futuro."""
    if not iso:
        return None
    diferenca: timedelta = agora.date() - date.fromisoformat(iso)
    return diferenca.days
