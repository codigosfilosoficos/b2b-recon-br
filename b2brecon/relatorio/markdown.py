"""Relatório em Markdown, para wiki, chamado ou repositório."""

from __future__ import annotations

import re

from b2brecon import URL_PROJETO, __version__
from b2brecon.comparacao import Comparacao
from b2brecon.modelo import Dossie, Severidade, Situacao
from b2brecon.relatorio import (
    AVISO,
    AVISO_DEMONSTRACAO,
    SITUACAO_FONTE,
    contagem,
    identidade,
    modo,
    pendencias,
    principais,
    quando,
    ressalva,
)
from b2brecon.texto import data_br


def escapar(texto: str) -> str:
    """Impede que texto do alvo vire marcação, link clicável ou menção a alguém."""
    texto = re.sub(r"([\\`*_\[\]|~])", r"\\\1", texto)
    texto = texto.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    texto = texto.replace("@", "&#64;").replace("://", "&#58;//")
    return re.sub(r"\bwww\.", "www&#46;", texto, flags=re.IGNORECASE)


def _tabela(cabecalho: tuple[str, ...], linhas: list[tuple[str, ...]]) -> list[str]:
    saida = ["| " + " | ".join(cabecalho) + " |", "|" + " --- |" * len(cabecalho)]
    return saida + ["| " + " | ".join(map(escapar, linha)) + " |" for linha in linhas]


def renderizar(dossie: Dossie, comparacao: Comparacao | None = None) -> str:
    e = escapar
    m = [f"# Dossiê de fornecedor: {e(dossie.contexto.alvo)}", ""]
    if dossie.demonstracao:
        m += [f"> {AVISO_DEMONSTRACAO}", ""]
    m += [
        f"**Risco {dossie.risco}**, índice {dossie.indice} de 100, com {dossie.cobertura}% de "
        f"cobertura. Achados: {contagem(dossie)}.",
        "",
        *([f"Pesam mais: {principais(dossie)}.", ""] if principais(dossie) else []),
        f"Gerado em {quando(dossie)}, no modo {modo(dossie)}.",
    ]
    if ressalva(dossie):
        m += ["", f"> {ressalva(dossie)}"]

    if comparacao:
        m += ["", f"## O que mudou desde {data_br(comparacao.anterior_em)}", ""]
        if comparacao.indice_anterior != dossie.indice:
            m.append(f"- Índice de {comparacao.indice_anterior} para {dossie.indice}")
        m += [f"- {c.tipo.capitalize()}: {e(c.texto)}" for c in comparacao.mudancas]
        if not comparacao.mudancas:
            m.append("- Nada relevante.")

    campos = identidade(dossie)
    if campos:
        m += ["", "## Quem é", "", *_tabela(("Campo", "Valor"), list(campos))]

    if dossie.linha_do_tempo:
        m += ["", "## Linha do tempo", ""]
        m += _tabela(
            ("Data", "Evento"), [(data_br(x.data), x.texto) for x in dossie.linha_do_tempo]
        )

    if dossie.achados:
        m += ["", "## Achados"]
        for v in dossie.achados:
            indicio = ", indício" if v.indicio else ""
            m += ["", f"### {v.id} {v.titulo} ({v.severidade.rotulo}{indicio})", ""]
            m += [e(v.evidencia), "", f"**Por que importa:** {v.impacto}"]
            if v.recomendacao:
                m += ["", f"**O que fazer:** {v.recomendacao}"]
            if v.referencia and v.severidade > Severidade.INFO:
                m += ["", f"Referência: {v.referencia}"]

    perguntas = dossie.perguntas()
    if perguntas:
        m += ["", "## Perguntas para o fornecedor", ""]
        for i, pergunta in enumerate(perguntas, 1):
            m += [f"{i}. {pergunta.texto}", f"   Motivo: {e(pergunta.motivo)}"]

    em_ordem = dossie.com_situacao(Situacao.OK)
    if em_ordem:
        m += ["", "## Em ordem", ""]
        m += [f"- **{v.titulo}.** {e(v.evidencia)}" for v in em_ordem]

    for titulo, itens in pendencias(dossie):
        m += ["", f"## {titulo}", ""]
        m += [f"- {e(motivo)} Afeta: {afetadas}." for motivo, afetadas in itens]

    m += ["", "## Fontes", ""]
    m += _tabela(
        ("Fonte", "Resultado", "Detalhe"),
        [(f.nome, SITUACAO_FONTE[f.situacao], f.detalhe) for f in dossie.fontes],
    )
    m += ["", "---", "", f"{AVISO} Gerado por [B2B-Recon-BR]({URL_PROJETO}) {__version__}.", ""]
    return "\n".join(m)
