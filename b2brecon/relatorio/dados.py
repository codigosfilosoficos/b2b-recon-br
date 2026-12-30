"""Saídas para outros programas: JSON completo e NDJSON para SIEM."""

from __future__ import annotations

import json
from typing import Any

from b2brecon.comparacao import Comparacao
from b2brecon.modelo import Dossie, Severidade


def em_json(dossie: Dossie, comparacao: Comparacao | None = None) -> str:
    dados = dossie.para_json()
    if comparacao:
        dados["comparacao"] = comparacao.para_json()
    return json.dumps(dados, ensure_ascii=False, indent=2) + "\n"


def em_ndjson(dossie: Dossie, comparacao: Comparacao | None = None) -> str:
    """Um evento por linha, no formato que Wazuh, Elastic e Splunk leem sem adaptação.

    Tudo fica dentro de "b2brecon" para não colidir com campos do próprio SIEM.
    """

    def evento(nome: str, **campos: Any) -> str:
        corpo = {"evento": nome, "alvo": dossie.contexto.alvo, **campos}
        linha = {"timestamp": dossie.gerado_em, "b2brecon": corpo}
        return json.dumps(linha, ensure_ascii=False, separators=(",", ":"))

    linhas = [
        evento(
            "resumo",
            indice=dossie.indice,
            nivel=dossie.nivel,
            cobertura=dossie.cobertura,
            achados={s.chave: sum(v.severidade is s for v in dossie.achados) for s in Severidade},
        )
    ]
    linhas += [
        evento(
            "achado",
            regra=v.id,
            area=v.area,
            titulo=v.titulo,
            evidencia=v.evidencia,
            severidade=v.severidade.chave,
            indicio=v.indicio,
        )
        for v in dossie.achados
    ]
    if comparacao:
        linhas += [
            evento("mudanca", tipo=m.tipo, regra=m.regra, severidade=m.severidade, texto=m.texto)
            for m in comparacao.mudancas
        ]
    return "\n".join(linhas) + "\n"
