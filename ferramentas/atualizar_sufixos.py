#!/usr/bin/env python3
"""Gera `b2brecon/_sufixos.py` a partir da Public Suffix List.

A lista completa tem milhares de regras. Aqui ficam todas as do .br e, dos outros
países, só as categorias comuns, como co.uk e com.pt. Uso:

    curl -O https://publicsuffix.org/list/public_suffix_list.dat
    python3 ferramentas/atualizar_sufixos.py public_suffix_list.dat
"""

from __future__ import annotations

import sys
from datetime import date
from pathlib import Path

CATEGORIAS = set(
    "ac adv biz co com edu firm go gob gov gv id in ind info ltd me mil ne net nom or org plc "
    "web".split()
)
DESTINO = Path(__file__).resolve().parent.parent / "b2brecon" / "_sufixos.py"
CABECALHO = '''\
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#
# Recorte da Public Suffix List (https://publicsuffix.org), gerado em {data}
# por ferramentas/atualizar_sufixos.py. Não edite à mão.

"""Sufixos públicos com mais de um nível, sob os quais se registram domínios."""

SUFIXOS = frozenset(
    """
{sufixos}
    """.split()
)

# Regras curinga: todo nome sob estes sufixos também é um sufixo (fulano.silva.nom.br).
CURINGAS = frozenset({curingas!r}.split())
'''


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    icann = Path(sys.argv[1]).read_text(encoding="utf-8").split("===END ICANN DOMAINS===")[0]
    regras = [linha.strip() for linha in icann.splitlines()]
    regras = [r for r in regras if "." in r and not r.startswith("//") and r.isascii()]

    curingas = sorted(r[2:] for r in regras if r.startswith("*.") and r.endswith(".br"))
    sufixos = sorted(
        r
        for r in regras
        if r[0] not in "*!"
        and (r.endswith(".br") or (r.count(".") == 1 and r.split(".")[0] in CATEGORIAS))
    )

    linhas, atual = [], ""
    for sufixo in sufixos:
        if len(atual) + len(sufixo) > 92:
            linhas.append("    " + atual.rstrip())
            atual = ""
        atual += sufixo + " "
    linhas.append("    " + atual.rstrip())
    DESTINO.write_text(
        CABECALHO.format(
            data=date.today().isoformat(), sufixos="\n".join(linhas), curingas=" ".join(curingas)
        ),
        encoding="utf-8",
    )
    print(f"{len(sufixos)} sufixos gravados em {DESTINO}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
