"""Site do alvo: por visita direta (modo ativo) ou por cópia arquivada (modo passivo)."""

from __future__ import annotations

import html
import re
from http.cookies import CookieError, SimpleCookie
from urllib.parse import quote

from b2brecon import cnpj
from b2brecon.coleta import Meios, dias_desde, ler_data
from b2brecon.modelo import Cookie, Historico, Web
from b2brecon.rede import ErroFonte, PortaFechada, Resposta
from b2brecon.texto import limpar

_CABECALHOS = (
    "content-security-policy",
    "content-security-policy-report-only",
    "permissions-policy",
    "referrer-policy",
    "server",
    "strict-transport-security",
    "x-aspnet-version",
    "x-content-type-options",
    "x-frame-options",
    "x-powered-by",
)
_CDX = "https://web.archive.org/cdx/search/cdx"
TEXTO_MINIMO = 30  # palavras; abaixo disso, a falta de CNPJ não quer dizer nada


def texto_visivel(pagina: str) -> str:
    """HTML sem scripts, estilos e marcação, com as entidades resolvidas."""
    sem_codigo = re.sub(r"(?is)<(script|style)\b.*?(?:</\1\s*>|\Z)", " ", pagina)
    return html.unescape(re.sub(r"<[^>]*>", " ", sem_codigo))


def ler_cnpjs(pagina: str) -> list[str] | None:
    """CNPJs que a página exibe, ou None quando ela quase não tem texto para ler."""
    texto = texto_visivel(pagina)
    achados = cnpj.extrair(texto)
    return achados if achados or len(texto.split()) >= TEXTO_MINIMO else None


def coletar(meios: Meios) -> tuple[Web, list[str] | None]:
    """Visita o site e devolve os fatos e os CNPJs que a página inicial exibe."""
    alvo = meios.contexto.alvo
    web = Web()
    hosts = [alvo] if alvo.startswith("www.") else [alvo, f"www.{alvo}"]
    host, visita = "", None
    erros = []
    for host in hosts:
        try:
            visita = meios.alvo.visitar(f"https://{host}/")
            web.https = True
            break
        except ErroFonte as erro:
            erros.append(f"{host}: {erro}")
    if visita is None:
        # Sem HTTPS em lugar nenhum. O HTTP puro ainda diz se o site existe.
        for host in hosts:
            try:
                visita = meios.alvo.visitar(f"http://{host}/")
                break
            except ErroFonte:
                continue
    if visita is None:
        raise ErroFonte("; ".join(dict.fromkeys(erros)))

    resposta = visita.resposta
    web.status = resposta.status
    web.url_final = limpar(visita.saltos[-1], 300)
    web.saltos = [limpar(s, 300) for s in visita.saltos]
    web.parada = limpar(visita.parada, 200)
    for nome in _CABECALHOS:
        valor = resposta.cabecalho(nome)
        if valor is not None:
            web.cabecalhos[nome] = limpar(valor, 2000)
    web.cookies = [c for v in resposta.todos("set-cookie") for c in ler_cookie(v)]
    if visita.tls:
        web.tls_versao = visita.tls.versao
        web.tls_emissor = limpar(visita.tls.emissor, 100)
        web.tls_expira = visita.tls.expira or None
        web.tls_erro = limpar(visita.tls.erro, 160)
        web.tls_erro_codigo = visita.tls.erro_codigo

    pagina = resposta.texto()
    titulo = re.search(r"(?is)<title[^>]*>(.*?)</title", pagina)
    web.titulo = limpar(html.unescape(titulo.group(1)), 160) if titulo else ""
    web.wordpress = bool(
        re.search(r"/wp-(?:content|includes)/|name=[\"']generator[\"'][^>]*WordPress", pagina, re.I)
    )

    if web.https:
        web.http_redireciona = _redireciona(meios, host)
        web.security_txt = _security_txt(meios, host)
        try:
            web.tls_antigo = meios.alvo.aceita_tls_antigo(host)
        except ErroFonte:
            web.tls_antigo = None
        if web.wordpress:
            web.wp_autores = _autores(meios, web.url_final)
    # Página de bloqueio ou visita interrompida não diz o que o site mostra.
    legivel = resposta.status < 400 and not visita.parada
    return web, ler_cnpjs(pagina) if legivel else None


def ler_cookie(cabecalho: str) -> list[Cookie]:
    try:
        lidos = SimpleCookie(cabecalho)
    except CookieError:
        return []
    return [
        Cookie(
            nome=limpar(nome, 80),
            seguro=bool(c["secure"]),
            http_only=bool(c["httponly"]),
            same_site=limpar(c["samesite"], 10).lower(),
        )
        for nome, c in lidos.items()
    ]


def _redireciona(meios: Meios, host: str) -> bool | None:
    """A porta 80 leva para HTTPS? Fechada também vale: ninguém navega sem cifra."""
    try:
        visita = meios.alvo.visitar(f"http://{host}/")
    except PortaFechada:
        return True
    except ErroFonte:
        return None
    return visita.saltos[-1].startswith("https://")


def _security_txt(meios: Meios, host: str) -> str | None:
    try:
        resposta = meios.alvo.visitar(f"https://{host}/.well-known/security.txt").resposta
    except ErroFonte:
        return None
    return avaliar_security_txt(resposta, meios)


def avaliar_security_txt(resposta: Resposta, meios: Meios) -> str:
    texto = resposta.texto()
    # Muitos sites devolvem a página inicial com status 200 para qualquer endereço.
    if resposta.status != 200 or re.search(r"(?i)<html|<!doctype", texto[:2000]):
        return "ausente"
    if not re.search(r"(?im)^contact:\s*\S", texto):
        return "sem contato"
    validade = re.search(r"(?im)^expires:\s*(\S+)", texto)
    dias = dias_desde(ler_data(validade.group(1)) if validade else None, meios.agora)
    return "expirado" if dias is not None and dias > 0 else "ok"


def _autores(meios: Meios, base: str) -> int | None:
    """Conta os autores que o WordPress lista em público, sem guardar os nomes."""
    raiz = "/".join(base.split("/")[:3])
    try:
        resposta = meios.alvo.visitar(f"{raiz}/wp-json/wp/v2/users?per_page=1").resposta
    except ErroFonte:
        return None
    total = resposta.cabecalho("x-wp-total") or ""
    if resposta.status == 200 and total.isdigit():
        return int(total)
    return 0 if resposta.status in (401, 403, 404) else None


# --- Wayback Machine ---------------------------------------------------------


Captura = tuple[str, str]  # carimbo de tempo e endereço original


def coletar_historico(meios: Meios) -> tuple[Historico, Captura | None]:
    primeira = _captura(meios, 1)
    if not primeira:
        return Historico(), None
    ultima = _captura(meios, -1) or primeira
    return Historico(ler_data(primeira[0][:8]), ler_data(ultima[0][:8])), ultima


def _captura(meios: Meios, limite: int) -> Captura | None:
    """Primeira (limite 1) ou última (limite -1) cópia da página inicial."""
    url = (
        f"{_CDX}?url={quote(meios.contexto.alvo)}&output=json&fl=timestamp,original"
        f"&filter=statuscode:200&limit={limite}&gzip=false"
    )
    linhas = meios.fontes.json(url, timeout=25)
    # A primeira linha traz os nomes das colunas.
    if not isinstance(linhas, list) or len(linhas) < 2:
        return None
    # Com limite -1 o servidor pode devolver mais de uma linha; a última é a mais nova.
    carimbo, original = str(linhas[-1][0]), str(linhas[-1][1])
    return (carimbo, original) if re.fullmatch(r"\d{14}", carimbo) else None


def cnpjs_arquivados(meios: Meios, captura: Captura) -> list[str] | None:
    """Lê os CNPJs da cópia arquivada, sem tocar no site do alvo."""
    carimbo, original = captura
    # O sufixo "id_" devolve a página original, sem a barra do Wayback.
    resposta = meios.fontes.obter(
        f"https://web.archive.org/web/{carimbo}id_/{quote(original, safe=':/')}",
        timeout=30,
        limite=5_000_000,
    )
    return ler_cnpjs(resposta.texto())
