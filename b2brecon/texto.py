"""Limpeza e formatação de texto.

Quase tudo o que a ferramenta mostra vem do alvo: registros TXT, cabeçalhos HTTP,
título da página, WHOIS. Quem controla esse conteúdo pode incluir sequências de
escape para reescrever o terminal de quem está investigando. Por isso todo texto
externo passa por `limpar` antes de entrar no dossiê.
"""

from __future__ import annotations

import re
import unicodedata
from datetime import date

_ESCAPES = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?"  # OSC: título da janela, links, área de transferência
    r"|\x1b[P^_X][^\x1b]*(?:\x1b\\)?"  # DCS, PM, APC, SOS
    r"|[\x1b\x9b]\[?[0-?]*[ -/]*[@-~]"  # CSI e escapes curtos
)
_ESPACOS = re.compile(r"\s+")
_CONECTIVOS = {"da", "das", "de", "do", "dos", "e"}


def limpar(valor: object, limite: int = 400) -> str:
    """Devolve texto em uma linha, sem controle, escape ou inversão bidirecional."""
    if valor is None:
        return ""
    texto = _ESCAPES.sub("", str(valor))
    # Categoria "C": controle, formatação invisível (bidi, zero-width) e código inválido.
    texto = "".join(
        " " if c in "\n\r\t" else c
        for c in texto
        if c in "\n\r\t" or unicodedata.category(c)[0] != "C"
    )
    texto = _ESPACOS.sub(" ", texto).strip()
    if len(texto) > limite:
        texto = texto[: limite - 1].rstrip() + "…"
    return texto


def mascarar_nome(nome: object) -> str:
    """Reduz o nome de uma pessoa física às iniciais: "Ana de Souza" vira "A. de S."."""
    partes = [
        p.lower() if p.lower() in _CONECTIVOS else p[0].upper() + "."
        for p in limpar(nome, 120).split()
    ]
    return " ".join(partes)


def dinheiro(valor: float) -> str:
    """Formata em reais no padrão brasileiro."""
    texto = f"{valor:,.2f}".replace(",", "\0").replace(".", ",").replace("\0", ".")
    return f"R$ {texto}"


def data_br(iso: str | None) -> str:
    """Converte `2026-12-29` em `29/12/2026`; devolve "?" quando não há data."""
    if not iso:
        return "?"
    try:
        return date.fromisoformat(iso[:10]).strftime("%d/%m/%Y")
    except ValueError:
        return "?"


def duracao(dias: int) -> str:
    """Descreve um intervalo do jeito que uma pessoa falaria."""
    dias = abs(dias)
    if dias < 60:
        return "1 dia" if dias == 1 else f"{dias} dias"
    if dias < 365:
        return f"{dias // 30} meses"
    anos, meses = dias // 365, (dias % 365) // 30
    texto = "1 ano" if anos == 1 else f"{anos} anos"
    if anos < 3 and meses:
        texto += " e 1 mês" if meses == 1 else f" e {meses} meses"
    return texto


def enumerar(itens: list[str], maximo: int = 6) -> str:
    """Junta itens em uma frase curta e diz quantos ficaram de fora."""
    if len(itens) > maximo:
        return ", ".join(itens[:maximo]) + f" e mais {len(itens) - maximo}"
    if len(itens) > 1:
        return ", ".join(itens[:-1]) + " e " + itens[-1]
    return itens[0] if itens else ""
