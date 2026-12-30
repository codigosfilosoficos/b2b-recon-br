"""Relatório para ler no terminal."""

from __future__ import annotations

import textwrap

from b2brecon import __version__
from b2brecon.comparacao import Comparacao
from b2brecon.modelo import Dossie, Severidade, Situacao, Verificacao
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

_CORES = {
    "negrito": "1",
    "fraco": "2",
    "titulo": "1;34",
    "verde": "32",
    "amarelo": "33",
    "vermelho": "31",
    "critico": "1;97;41",
    "alto": "1;31",
    "moderado": "1;33",
    "baixo": "1;32",
    "inconclusivo": "1;35",
}
_SEVERIDADE = {
    Severidade.CRITICA: "critico",
    Severidade.ALTA: "alto",
    Severidade.MEDIA: "moderado",
    Severidade.BAIXA: "negrito",
    Severidade.INFO: "fraco",
}
_MUDANCA = {"piorou": "vermelho", "melhorou": "verde", "mudou": "amarelo"}


class _Pagina:
    def __init__(self, cor: bool, largura: int) -> None:
        self.cor = cor
        self.largura = max(60, min(largura, 100))
        self.linhas: list[str] = []

    def pintar(self, texto: str, estilo: str) -> str:
        return f"\033[{_CORES[estilo]}m{texto}\033[0m" if self.cor else texto

    def titulo(self, texto: str) -> None:
        self.linhas += ["", self.pintar(texto, "titulo")]

    def paragrafo(self, texto: str, recuo: int = 2, primeiro: str = "", estilo: str = "") -> None:
        """Quebra o texto na largura da tela; `primeiro` ocupa o recuo da primeira linha."""
        corpo = textwrap.wrap(texto, self.largura - recuo, break_on_hyphens=False) or [""]
        for i, linha in enumerate(corpo):
            margem = primeiro if i == 0 and primeiro else " " * recuo
            self.linhas.append(margem + (self.pintar(linha, estilo) if estilo else linha))

    def par(self, rotulo: str, valor: str, coluna: int) -> None:
        inicio = "  " + self.pintar(rotulo.ljust(coluna), "fraco") + " "
        self.paragrafo(valor, coluna + 3, inicio)


def renderizar(
    dossie: Dossie,
    comparacao: Comparacao | None = None,
    *,
    cor: bool = True,
    largura: int = 88,
    detalhado: bool = False,
) -> str:
    p = _Pagina(cor, largura)
    if dossie.demonstracao:
        p.linhas.append(p.pintar(AVISO_DEMONSTRACAO, "amarelo"))
    p.linhas.append(p.pintar(dossie.contexto.alvo, "negrito"))
    p.linhas.append(
        p.pintar(f"B2B-Recon-BR {__version__}, modo {modo(dossie)}, {quando(dossie)}", "fraco")
    )
    p.linhas.append("─" * p.largura)
    nivel = p.pintar(f" Risco {dossie.risco} ", dossie.nivel)
    p.linhas.append(f"{nivel}  índice {dossie.indice} de 100, cobertura {dossie.cobertura}%")
    p.linhas.append(f" Achados: {contagem(dossie)}")
    if principais(dossie):
        p.paragrafo(f"Pesam mais: {principais(dossie)}", 13, " ")
    if ressalva(dossie):
        p.paragrafo(ressalva(dossie), 1, " ", "amarelo")

    if comparacao:
        _comparacao(p, dossie, comparacao)

    campos = identidade(dossie)
    if campos:
        p.titulo("Quem é")
        coluna = max(len(rotulo) for rotulo, _ in campos)
        for rotulo, valor in campos:
            p.par(rotulo, valor, coluna)

    if dossie.linha_do_tempo:
        p.titulo("Linha do tempo")
        for evento in dossie.linha_do_tempo:
            texto = f"{data_br(evento.data)}  {evento.texto}"
            p.linhas.append("  " + (p.pintar(texto, "fraco") if evento.futuro else texto))

    if dossie.achados:
        p.titulo("Achados")
        for v in dossie.achados:
            _achado(p, v, detalhado)
            if detalhado or v.severidade >= Severidade.MEDIA:
                p.linhas.append("")
        if not p.linhas[-1]:
            p.linhas.pop()

    em_ordem = dossie.com_situacao(Situacao.OK)
    if em_ordem:
        p.titulo(f"Em ordem ({len(em_ordem)})")
        if detalhado:
            for v in em_ordem:
                p.paragrafo(f"{v.titulo}. {v.evidencia}", 4, "  " + p.pintar("✓", "verde") + " ")
        else:
            p.paragrafo("; ".join(v.titulo for v in em_ordem) + ".")

    for titulo, itens in pendencias(dossie):
        p.titulo(titulo)
        for motivo, afetadas in itens:
            p.paragrafo(motivo, 4, "  " + p.pintar("?", "amarelo") + " ")
            p.paragrafo(afetadas, 4, estilo="fraco")

    perguntas = dossie.perguntas()
    if perguntas:
        p.titulo("Perguntas para o fornecedor")
        for i, pergunta in enumerate(perguntas, 1):
            p.paragrafo(pergunta.texto, 5, f"  {i}. ")
            p.paragrafo(f"Motivo: {pergunta.motivo}", 5, estilo="fraco")

    p.titulo("Fontes")
    nomes = max(len(f.nome) for f in dossie.fontes)
    for fonte in dossie.fontes:
        marca = {"ok": "verde", "erro": "vermelho"}.get(fonte.situacao, "fraco")
        situacao = p.pintar(SITUACAO_FONTE[fonte.situacao].ljust(12), marca)
        tempo = f"{fonte.ms / 1000:.1f} s" if fonte.situacao != "pulada" else ""
        detalhe = " ".join(filter(None, (tempo, fonte.detalhe)))
        p.paragrafo(detalhe, nomes + 16, f"  {fonte.nome.ljust(nomes)} {situacao} ")

    p.linhas.append("")
    p.paragrafo(AVISO, 0, estilo="fraco")
    return "\n".join(linha.rstrip() for linha in p.linhas) + "\n"


def _achado(p: _Pagina, v: Verificacao, detalhado: bool) -> None:
    rotulo = v.severidade.rotulo.capitalize()
    marca = p.pintar(rotulo, _SEVERIDADE[v.severidade])
    indicio = p.pintar(" (indício)", "fraco") if v.indicio else ""
    espaco = " " * (12 - len(rotulo))
    p.linhas.append(f"  {marca}{espaco}{p.pintar(v.titulo, 'negrito')}{indicio}  {v.id}")
    p.paragrafo(v.evidencia, 14)
    # Achado leve só mostra a evidência; o resto aparece com --detalhes e nos outros formatos.
    if v.severidade >= Severidade.MEDIA or detalhado:
        p.paragrafo(v.impacto, 14, estilo="fraco")
        if v.recomendacao:
            p.paragrafo(v.recomendacao, 14, " " * 12 + p.pintar("›", "titulo") + " ")


def _comparacao(p: _Pagina, dossie: Dossie, comparacao: Comparacao) -> None:
    p.titulo(f"O que mudou desde {data_br(comparacao.anterior_em)}")
    variacao = dossie.indice - comparacao.indice_anterior
    if variacao:
        p.linhas.append(f"  Índice de {comparacao.indice_anterior} para {dossie.indice}")
    if not comparacao.mudancas:
        p.linhas.append("  Nada relevante.")
    for m in comparacao.mudancas:
        marca = p.pintar(m.tipo.ljust(9), _MUDANCA[m.tipo])
        p.paragrafo(m.texto, 12, f"  {marca} ")
