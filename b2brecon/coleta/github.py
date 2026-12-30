"""Conta do GitHub indicada pelo fornecedor. Só datas e contagens, sem dados do perfil."""

from __future__ import annotations

import re

from b2brecon.coleta import Meios, ler_data
from b2brecon.modelo import GitHub
from b2brecon.rede import ErroFonte
from b2brecon.texto import limpar

_USUARIO = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?")


def usuario_valido(usuario: str) -> bool:
    return bool(_USUARIO.fullmatch(usuario))


def coletar(meios: Meios) -> GitHub:
    usuario = meios.usuario_github
    base = f"https://api.github.com/users/{usuario}"
    conta = meios.fontes.json(base)
    repositorios = meios.fontes.json(f"{base}/repos?per_page=100&sort=pushed&type=owner")
    if not isinstance(conta, dict) or not isinstance(repositorios, list):
        raise ErroFonte("resposta inesperada do GitHub")
    proprios = [r for r in repositorios if not r.get("fork")]
    envios = [d for d in (ler_data(r.get("pushed_at")) for r in proprios) if d]
    return GitHub(
        usuario=limpar(conta.get("login"), 40),
        tipo="organização" if conta.get("type") == "Organization" else "pessoa",
        criado=ler_data(conta.get("created_at")),
        repositorios=int(conta.get("public_repos") or 0),
        proprios=len(proprios),
        ultimo_envio=max(envios, default=None),
    )
