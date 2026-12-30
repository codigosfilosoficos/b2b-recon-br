"""Relatório em HTML: um arquivo só, pronto para imprimir ou anexar.

A página não tem JavaScript e declara uma política (CSP) que proíbe carregar
qualquer coisa. Se um texto do alvo escapasse do tratamento, ainda assim nada seria
executado nem buscado na rede.

O desenho vem do comprovante de CNPJ da Receita: campos em quadro, rótulo pequeno em
cima e valor embaixo. O veredito é um carimbo.
"""

from __future__ import annotations

import math
from datetime import date
from html import escape as e

from b2brecon import URL_PROJETO, __version__
from b2brecon.comparacao import Comparacao
from b2brecon.modelo import Dossie, Evento, Severidade, Situacao, Verificacao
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
from b2brecon.texto import data_br, duracao, enumerar

MAX_SUBDOMINIOS = 40
_LARGOS = {
    "Razão social",
    "Atividade principal",
    "Sócios e administradores",
    "Título do site",
    "Fornecedores do fornecedor",
}
_CSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"

_ESTILO = """
:root {
  --papel: #fff; --mesa: #e3e8ef; --tinta: #16213a; --suave: #55617a;
  --carbono: #2b4c9b; --linha: #b7c3da; --campo: #f5f7fb;
  --critico: #9c1230; --alto: #b3420f; --moderado: #7d5b00; --baixo: #1d6b49;
  --inconclusivo: #5a4a8a; --info: #55617a;
  --leitura: "Iowan Old Style", "Palatino Linotype", Palatino, "Book Antiqua", P052, Georgia, serif;
  --forma: "Avenir Next", "Segoe UI", "Helvetica Neue", Ubuntu, Arial, sans-serif;
  color-scheme: light;
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--mesa); color: var(--tinta);
  font: 1.0625rem/1.55 var(--leitura);
  -webkit-print-color-adjust: exact; print-color-adjust: exact; }
.folha { max-width: 58rem; margin: 2rem auto; padding: 3rem 3.5rem 2.5rem;
  background: var(--papel); }
.faixa { margin: -3rem -3.5rem 2rem; padding: .55rem 3.5rem; background: #ffe9a8;
  font: 600 .875rem/1.4 var(--forma); }

.capa { display: flex; justify-content: space-between; align-items: center; gap: 2rem; }
h1 { margin: 0 0 .5rem; font-size: 2.1rem; line-height: 1.15; font-weight: 600;
  overflow-wrap: anywhere; }
.capa p { margin: 0; color: var(--suave); }
.capa .pesam { margin-top: .6rem; color: var(--tinta); }
.carimbo { flex: none; margin: .5rem .75rem; padding: .7rem 1.15rem .6rem; text-align: center;
  color: var(--nivel); border: .22rem solid; border-radius: .4rem;
  outline: .07rem solid; outline-offset: -.42rem; transform: rotate(-7deg);
  font-family: var(--forma); filter: url(#tinta); }
.carimbo strong { display: block; font-size: 1.5rem; line-height: 1.2; font-weight: 800;
  text-transform: uppercase; letter-spacing: .05em; }
.carimbo span { font-size: .8125rem; font-weight: 600; }
.ressalva { margin: 1.5rem 0 0; padding: .7rem 1rem; border: 1px solid var(--inconclusivo);
  color: var(--inconclusivo); }

h2 { margin: 2.75rem 0 .9rem; padding-bottom: .35rem; border-bottom: 2px solid var(--carbono);
  font: 700 1.125rem/1.3 var(--forma); color: var(--carbono); }

.quadro { display: flex; flex-wrap: wrap; gap: 1px; margin: 0; background: var(--linha);
  border: 1px solid var(--linha); }
.quadro div { flex: 1 1 13rem; padding: .45rem .7rem .55rem; background: var(--campo); }
.quadro .largo { flex-basis: 24rem; }
dt { font: 500 .75rem/1.4 var(--forma); color: var(--carbono); }
dd { margin: 0; line-height: 1.35; overflow-wrap: anywhere; }

.tempo { list-style: none; margin: 0; padding: 0; }
.tempo li { display: grid; grid-template-columns: 6.5rem 1fr; }
.tempo time { font: 600 .9375rem/1.6 var(--forma); font-variant-numeric: tabular-nums; }
.tempo div { position: relative; padding: 0 0 var(--vao) 1.5rem;
  border-left: 2px solid var(--linha); }
.tempo div::before { content: ""; position: absolute; left: -.4rem; top: .5rem; width: .7rem;
  height: .7rem; border-radius: 50%; background: var(--carbono);
  box-shadow: 0 0 0 .2rem var(--papel); }
.tempo li:last-child div { border-color: transparent; }
.tempo .futuro div::before { background: var(--papel); border: 2px solid var(--carbono); }
.tempo small { color: var(--suave); font-size: .875rem; }

.achado { display: grid; grid-template-columns: 6.5rem 1fr; padding: 1.1rem 0;
  border-bottom: 1px solid var(--linha); break-inside: avoid; }
.achado:last-child { border: 0; }
.grau { font: 700 .9375rem/1.5 var(--forma); color: var(--nivel); }
.grau small { display: block; font-weight: 500; font-size: .75rem; color: var(--suave); }
.achado h3 { margin: 0 0 .2rem; font: 700 1rem/1.5 var(--forma); }
.achado p { margin: 0 0 .5rem; max-width: 40rem; overflow-wrap: anywhere; }
.achado .prova { font-size: 1.125rem; line-height: 1.45; }
.achado .acao { padding-left: .9rem; border-left: .2rem solid var(--linha); }
.fonte { margin: 0; font: .8125rem/1.4 var(--forma); color: var(--suave); }

.n-critico { --nivel: var(--critico); } .n-alto { --nivel: var(--alto); }
.n-moderado { --nivel: var(--moderado); } .n-baixo { --nivel: var(--baixo); }
.n-inconclusivo { --nivel: var(--inconclusivo); } .n-info { --nivel: var(--info); }
.s-critica { --nivel: var(--critico); } .s-alta { --nivel: var(--alto); }
.s-media { --nivel: var(--moderado); } .s-baixa { --nivel: var(--carbono); }
.s-info { --nivel: var(--info); }

.perguntas { margin: 0; padding-left: 1.6rem; }
.perguntas li { padding: .25rem 0 .25rem .4rem; max-width: 42rem; }
.perguntas li::marker { font: 700 1rem var(--forma); color: var(--carbono); }
.perguntas small { display: block; font-size: .875rem; line-height: 1.4; color: var(--suave); }
.lista { margin: 0; padding: 0; list-style: none; columns: 2; column-gap: 2.5rem; }
.lista li { break-inside: avoid; padding-bottom: .7rem; line-height: 1.4; overflow-wrap: anywhere; }
.lista strong, .mudou strong, .leves strong { display: block;
  font: 600 .9375rem/1.45 var(--forma); }
.mudou { margin: 0; padding: 0; list-style: none; }
.mudou li { display: grid; grid-template-columns: 6.5rem 1fr; padding: .3rem 0; }

table { width: 100%; border-collapse: collapse; font-size: .9375rem; line-height: 1.4; }
th { text-align: left; font: 600 .8125rem/1.4 var(--forma); color: var(--carbono); }
th, td { padding: .35rem .8rem .35rem 0; border-bottom: 1px solid var(--linha);
  vertical-align: top; overflow-wrap: anywhere; }
td small { display: block; font-size: .8125rem; color: var(--suave); }
.leves th:nth-child(1) { width: 6.5rem; }
.leves th:nth-child(3) { width: 38%; }
th, .num { white-space: nowrap; font-variant-numeric: tabular-nums; }
footer { margin-top: 2.5rem; padding-top: 1rem; border-top: 1px solid var(--linha);
  font: .8125rem/1.55 var(--forma); color: var(--suave); }
a { color: var(--carbono); }

@media (max-width: 40rem) {
  body { font-size: 1rem; }
  .folha { margin: 0; padding: 1.5rem 1.15rem; }
  .faixa { margin: -1.5rem -1.15rem 1.5rem; padding-inline: 1.15rem; }
  .capa { flex-direction: column; align-items: flex-start; gap: 1.25rem; }
  h1 { font-size: 1.6rem; }
  .achado { grid-template-columns: 1fr; }
  .grau small { display: inline; margin-left: .5rem; }
  .lista { columns: 1; }
}
@media print {
  @page { margin: 16mm 15mm; }
  body { background: none; font-size: 10.5pt; }
  .folha { max-width: none; margin: 0; padding: 0; }
  .faixa { margin: 0 0 1rem; padding-inline: .8rem; }
  h2 { break-after: avoid; }
  tr, .quadro div, .tempo li { break-inside: avoid; }
  /* Linhas para anotar a resposta do fornecedor durante a reunião. */
  .perguntas li { break-inside: avoid; padding-bottom: 1.9cm;
    background: linear-gradient(var(--linha), var(--linha)) 0 calc(100% - 1cm) / 100% 1px no-repeat,
      linear-gradient(var(--linha), var(--linha)) 0 calc(100% - .2cm) / 100% 1px no-repeat; }
}
"""

# Irregularidade de borda, como tinta de carimbo no papel.
_TINTA = (
    '<svg width="0" height="0" style="position:absolute" aria-hidden="true"><filter id="tinta">'
    '<feTurbulence type="fractalNoise" baseFrequency=".9" numOctaves="2" seed="7"/>'
    '<feDisplacementMap in="SourceGraphic" scale="1.6"/></filter></svg>'
)


def renderizar(dossie: Dossie, comparacao: Comparacao | None = None) -> str:
    c = dossie.contexto
    data = data_br(dossie.gerado_em)
    maiores = principais(dossie)
    pesam = f'<p class="pesam">Pesam mais: {e(maiores)}.</p>' if maiores else ""
    corpo = [
        f'<header class="capa"><div><h1>{e(c.alvo)}</h1>'
        f"<p>Dossiê de fornecedor, {e(quando(dossie))}, modo {modo(dossie)}.<br>"
        f"Achados: {e(contagem(dossie))}.<br>"
        f"Cobertura: {dossie.cobertura}% das verificações aplicáveis.</p>{pesam}</div>"
        f'<div class="carimbo n-{dossie.nivel}"><strong>Risco {dossie.risco}</strong>'
        f"<span>Índice {dossie.indice} de 100, {data}</span></div></header>"
    ]
    if ressalva(dossie):
        corpo.append(f'<p class="ressalva">{e(ressalva(dossie))}</p>')
    if comparacao:
        corpo += _comparacao(dossie, comparacao)

    campos = identidade(dossie)
    if campos:
        corpo.append('<h2>Quem é</h2><dl class="quadro">')
        for rotulo, valor in campos:
            largo = ' class="largo"' if rotulo in _LARGOS else ""
            corpo.append(f"<div{largo}><dt>{e(rotulo)}</dt><dd>{e(valor)}</dd></div>")
        corpo.append("</dl>")
    if dossie.linha_do_tempo:
        corpo.append('<h2>Linha do tempo</h2><ol class="tempo">')
        corpo += _tempo(dossie.linha_do_tempo)
        corpo.append("</ol>")
    graves = [v for v in dossie.achados if v.severidade >= Severidade.MEDIA]
    leves = [v for v in dossie.achados if v.severidade < Severidade.MEDIA]
    if graves:
        corpo.append("<h2>Achados</h2>")
        corpo += [_achado(v) for v in graves]
    if leves:
        corpo += _leves(leves, "Outros achados" if graves else "Achados")
    perguntas = dossie.perguntas()
    if perguntas:
        corpo.append('<h2>Perguntas para o fornecedor</h2><ol class="perguntas">')
        corpo += [f"<li>{e(p.texto)}<small>Motivo: {e(p.motivo)}</small></li>" for p in perguntas]
        corpo.append("</ol>")
    em_ordem = dossie.com_situacao(Situacao.OK)
    if em_ordem:
        corpo.append('<h2>Em ordem</h2><ul class="lista">')
        corpo += [f"<li><strong>{e(v.titulo)}</strong>{e(v.evidencia)}</li>" for v in em_ordem]
        corpo.append("</ul>")
    for titulo, itens in pendencias(dossie):
        corpo.append(f'<h2>{titulo}</h2><ul class="lista">')
        corpo += [f"<li><strong>{e(m)}</strong>Afeta: {e(a)}.</li>" for m, a in itens]
        corpo.append("</ul>")
    corpo += _subdominios(dossie)
    corpo += _fontes(dossie)
    corpo.append(
        f"<footer>{e(AVISO)}<br>Gerado por "
        f'<a href="{URL_PROJETO}">B2B-Recon-BR</a> {__version__}.</footer>'
    )

    faixa = f'<p class="faixa">{e(AVISO_DEMONSTRACAO)}</p>' if dossie.demonstracao else ""
    return (
        '<!doctype html>\n<html lang="pt-BR">\n<head>\n<meta charset="utf-8">\n'
        f'<meta http-equiv="Content-Security-Policy" content="{_CSP}">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta name="referrer" content="no-referrer">\n'
        f"<title>Dossiê de {e(c.alvo)}, {data}</title>\n<style>{_ESTILO}</style>\n</head>\n<body>\n"
        f'{_TINTA}\n<main class="folha">\n{faixa}'
        + "\n".join(corpo)
        + "\n</main>\n</body>\n</html>\n"
    )


def _tempo(eventos: list[Evento]) -> list[str]:
    """O espaço entre os pontos cresce com o tempo entre eles, em escala logarítmica."""
    linhas = []
    for i, evento in enumerate(eventos):
        dias = 0
        if i + 1 < len(eventos):
            dias = (date.fromisoformat(eventos[i + 1].data) - date.fromisoformat(evento.data)).days
        vao = 0.35 + min(3.2, 0.42 * math.log2(1 + dias / 15))
        passou = f" <small>{duracao(dias)} depois</small>" if dias >= 60 else ""
        classe = ' class="futuro"' if evento.futuro else ""
        linhas.append(
            f'<li{classe}><time datetime="{evento.data}">{data_br(evento.data)}</time>'
            f'<div style="--vao:{vao:.2f}rem">{e(evento.texto)}'
            + (f"<br>{passou}" if passou else "")
            + "</div></li>"
        )
    return linhas


def _achado(v: Verificacao) -> str:
    indicio = "<small>indício</small>" if v.indicio else ""
    acao = f'<p class="acao">{e(v.recomendacao)}</p>' if v.recomendacao else ""
    referencia = f"{v.id}. {v.referencia}" if v.referencia else v.id
    return (
        f'<article class="achado s-{v.severidade.chave}">'
        f'<div class="grau">{e(v.severidade.rotulo.capitalize())}{indicio}</div>'
        f'<div><h3>{e(v.titulo)}</h3><p class="prova">{e(v.evidencia)}</p>'
        f'<p>{e(v.impacto)}</p>{acao}<p class="fonte">{e(referencia)}</p></div></article>'
    )


def _leves(achados: list[Verificacao], titulo: str) -> list[str]:
    """Achados leves em tabela, para não esconder os graves em uma lista comprida."""
    linhas = [
        f'<h2>{titulo}</h2><table class="leves"><thead><tr><th>Gravidade</th><th>Achado</th>'
        "<th>O que fazer</th></tr></thead><tbody>"
    ]
    for v in achados:
        indicio = "<small>indício</small>" if v.indicio else ""
        linhas.append(
            f'<tr class="s-{v.severidade.chave}"><td class="grau">'
            f"{e(v.severidade.rotulo.capitalize())}{indicio}</td>"
            f"<td><strong>{e(v.titulo)}</strong>{e(v.evidencia)} "
            f'<span class="fonte">{v.id}</span></td><td>{e(v.recomendacao)}</td></tr>'
        )
    return [*linhas, "</tbody></table>"]


def _comparacao(dossie: Dossie, comparacao: Comparacao) -> list[str]:
    linhas = [f'<h2>O que mudou desde {data_br(comparacao.anterior_em)}</h2><ul class="mudou">']
    if comparacao.indice_anterior != dossie.indice:
        linhas.append(
            "<li><strong>Índice</strong>"
            f"<span>De {comparacao.indice_anterior} para {dossie.indice}.</span></li>"
        )
    for m in comparacao.mudancas:
        linhas.append(f"<li><strong>{m.tipo.capitalize()}</strong><span>{e(m.texto)}</span></li>")
    if len(linhas) == 1:
        linhas.append("<li><span>Nada relevante.</span></li>")
    return [*linhas, "</ul>"]


def _subdominios(dossie: Dossie) -> list[str]:
    ativos = dossie.fatos.superficie.ativos if dossie.fatos.superficie else []
    if not ativos:
        return []
    donos = {ip.endereco: ip.cdn or ip.rede for ip in dossie.fatos.ips}
    linhas = [
        "<h2>Subdomínios ativos</h2><table><thead><tr><th>Nome</th><th>Aponta para</th>"
        "<th>Rede</th></tr></thead><tbody>"
    ]
    for s in ativos[:MAX_SUBDOMINIOS]:
        destino = s.cname or ", ".join(s.ips[:3])
        if s.orfao:
            destino += " (não existe)"
        redes = ", ".join(dict.fromkeys(donos[ip] for ip in s.ips if donos.get(ip)))
        rede = "rede interna" if s.interno else redes
        # O nível já aparece no nome do curinga, então basta o começo de cada nome.
        curtos = [nome.removesuffix(s.nome[1:]) for nome in s.cobre]
        cobre = f"<small>responde por {e(enumerar(curtos, 4))}</small>" if curtos else ""
        linhas.append(
            f"<tr><td>{e(s.nome)}{cobre}</td><td>{e(destino)}</td><td>{e(rede)}</td></tr>"
        )
    linhas.append("</tbody></table>")
    if len(ativos) > MAX_SUBDOMINIOS:
        linhas.append(
            f"<p>E mais {len(ativos) - MAX_SUBDOMINIOS}. A lista completa está no JSON.</p>"
        )
    return linhas


def _fontes(dossie: Dossie) -> list[str]:
    linhas = [
        "<h2>Fontes consultadas</h2><table><thead><tr><th>Fonte</th><th>Resultado</th>"
        "<th>Tempo</th><th>Detalhe</th></tr></thead><tbody>"
    ]
    for f in dossie.fontes:
        tempo = "" if f.situacao == "pulada" else f"{f.ms / 1000:.1f} s".replace(".", ",")
        contato = "Contato direto com o alvo. " if f.contato_alvo else ""
        linhas.append(
            f'<tr><td>{e(f.nome)}</td><td class="num">{SITUACAO_FONTE[f.situacao]}</td>'
            f'<td class="num">{tempo}'
            f"</td><td>{e(contato + f.detalhe)}</td></tr>"
        )
    return [*linhas, "</tbody></table>"]
