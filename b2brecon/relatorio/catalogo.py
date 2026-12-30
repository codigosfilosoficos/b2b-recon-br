"""Catálogo das regras em Markdown. Gera docs/REGRAS.md, que nunca diverge do código."""

from __future__ import annotations

from b2brecon.regras.base import Regra

INTRODUCAO = """\
# Verificações

Gerado por `python3 -m b2brecon --regras > docs/REGRAS.md`. Um teste confere se este
arquivo está atualizado.

Gravidade e indício são decisões do projeto, não uma norma. Se a sua empresa pensa
diferente, mude a regra em `b2brecon/regras/` e os pesos em `b2brecon/risco.py`.
"""


def renderizar(catalogo: list[Regra]) -> str:
    linhas = [INTRODUCAO]
    area = ""
    for r in catalogo:
        if r.area != area:
            area = r.area
            linhas += [f"## {area}", ""]
        linhas += [
            f"### {r.id} {r.titulo}",
            "",
            f"**Falha como:** {r.problema}. **Gravidade:** {r.severidades}.",
            "",
            r.impacto,
        ]
        if r.recomendacao:
            linhas += ["", f"**O que fazer:** {r.recomendacao}"]
        if r.pergunta:
            linhas += ["", f"**Pergunte:** {r.pergunta}"]
        if r.referencia:
            linhas += ["", f"Referência: {r.referencia}."]
        linhas.append("")
    return "\n".join(linhas)
