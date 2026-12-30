"""Regras sobre o site. Só rodam no modo ativo."""

from __future__ import annotations

import re
from typing import Callable

from b2brecon.modelo import Web
from b2brecon.regras.base import (
    ALTA,
    BAIXA,
    INFO,
    MEDIA,
    SITE,
    Avaliador,
    Caso,
    Resultado,
    falha,
    inconclusiva,
    nao_se_aplica,
    ok,
    pulada,
    regra,
)
from b2brecon.texto import data_br, duracao, enumerar


def _com_site(funcao: Callable[[Caso, Web], Resultado]) -> Avaliador:
    def avaliador(caso: Caso) -> Resultado:
        if not caso.contexto.ativo:
            return pulada("Exige --ativo, que acessa o site do alvo.")
        if caso.fatos.web is None:
            return inconclusiva("O site não respondeu.")
        return funcao(caso, caso.fatos.web)

    return avaliador


def _com_cabecalhos(funcao: Callable[[Caso, Web], Resultado]) -> Avaliador:
    """Página de bloqueio não tem os cabeçalhos do site; avaliá-la acusaria à toa."""

    def filtrada(caso: Caso, web: Web) -> Resultado:
        if web.status >= 400:
            return inconclusiva(
                f"O site respondeu HTTP {web.status}. Os cabeçalhos podem ser do bloqueio."
            )
        if web.parada:
            return inconclusiva(f"A visita parou antes da página final: {web.parada}.")
        return funcao(caso, web)

    return _com_site(filtrada)


@regra(
    "WEB-01",
    SITE,
    "HTTPS com certificado válido",
    problema="Problema no HTTPS",
    severidades="alta (sem HTTPS ou inválido), média (cadeia incompleta ou vence em 7 dias)",
    impacto="Sem certificado válido, o visitante não sabe se está falando com o site certo.",
    recomendacao="Automatize a renovação do certificado.",
    pergunta="Quem cuida da renovação do certificado? Existe alerta de vencimento?",
    referencia="RFC 9110, seção 4.3.4",
)
@_com_site
def _certificado(caso: Caso, web: Web) -> Resultado:
    if not web.https:
        return falha(ALTA, "O site não responde em HTTPS.")
    if web.tls_erro_codigo in (20, 21):
        return falha(MEDIA, "O servidor não envia a cadeia completa do certificado.")
    if web.tls_erro:
        return falha(ALTA, f"Certificado inválido: {web.tls_erro}.")
    dias = caso.dias(web.tls_expira)
    if dias is None:
        return inconclusiva("Não foi possível ler a validade do certificado.")
    evidencia = f"{web.tls_versao}, emitido por {web.tls_emissor}, até {data_br(web.tls_expira)}."
    return falha(MEDIA, f"Vence em {duracao(dias)}. {evidencia}") if dias >= -7 else ok(evidencia)


@regra(
    "WEB-02",
    SITE,
    "HTTP leva para HTTPS",
    problema="Site abre sem cifra",
    severidades="média",
    impacto="Quem digita o endereço sem https navega em texto aberto.",
    recomendacao="Redirecione toda a porta 80 para HTTPS.",
    pergunta="Por que o site ainda atende sem cifra?",
)
@_com_site
def _http(caso: Caso, web: Web) -> Resultado:
    if not web.https:
        return nao_se_aplica("O site não responde em HTTPS.")
    if web.http_redireciona is None:
        return inconclusiva("A porta 80 não respondeu.")
    if web.http_redireciona:
        return ok("Todo acesso termina em HTTPS.")
    return falha(MEDIA, "A versão em HTTP abre sem redirecionar.")


@regra(
    "WEB-03",
    SITE,
    "HSTS",
    problema="HSTS ausente ou curto",
    severidades="baixa",
    impacto="Sem HSTS, a primeira visita ainda pode ser desviada para HTTP.",
    recomendacao="Envie Strict-Transport-Security com max-age de pelo menos 6 meses.",
    referencia="RFC 6797",
)
@_com_cabecalhos
def _hsts(caso: Caso, web: Web) -> Resultado:
    valor = web.cabecalhos.get("strict-transport-security", "")
    duracao_hsts = re.search(r"max-age\s*=\s*\"?(\d+)", valor, re.IGNORECASE)
    if not duracao_hsts:
        return falha(BAIXA, "O site não envia HSTS.")
    dias = int(duracao_hsts.group(1)[:12]) // 86_400
    if dias < 180:
        return falha(BAIXA, f"HSTS válido por apenas {duracao(dias)}.")
    return ok(f"HSTS válido por {duracao(dias)}.")


@regra(
    "WEB-04",
    SITE,
    "Política de conteúdo (CSP)",
    problema="CSP ausente ou frouxa",
    severidades="baixa (ausente), informativa (frouxa)",
    impacto="A CSP limita o estrago de um script injetado, como os que copiam dados de cartão.",
    recomendacao="Comece em modo de relatório e depois restrinja script-src com nonce.",
    referencia="W3C CSP Level 3",
)
@_com_cabecalhos
def _csp(caso: Caso, web: Web) -> Resultado:
    politica = web.cabecalhos.get("content-security-policy", "")
    if not politica:
        if "content-security-policy-report-only" in web.cabecalhos:
            return falha(BAIXA, "CSP só em modo de relatório, sem bloquear.")
        return falha(BAIXA, "O site não envia CSP.")
    diretivas = _diretivas(politica)
    scripts = diretivas.get("script-src", diretivas.get("default-src"))
    if scripts is None:
        return falha(INFO, "A CSP não limita a origem dos scripts.")
    tem_nonce = any(s.startswith(("'nonce-", "'sha")) for s in scripts)
    frouxas: list[str] = [f for f in ("*", "https:", "http:", "data:") if f in scripts]
    if "'strict-dynamic'" in scripts and tem_nonce:
        frouxas = []  # com strict-dynamic, o navegador ignora as listas de origem
    if "'unsafe-inline'" in scripts and not tem_nonce:
        frouxas.append("'unsafe-inline'")
    if frouxas:
        return falha(INFO, f"A CSP aceita scripts de {enumerar(frouxas)}.")
    return ok("CSP limita a origem dos scripts.")


def _diretivas(politica: str) -> dict[str, list[str]]:
    diretivas: dict[str, list[str]] = {}
    for parte in politica.split(";"):
        nome, *valores = parte.lower().split() or [""]
        diretivas.setdefault(nome, valores)  # diretiva repetida: vale a primeira
    return diretivas


@regra(
    "WEB-05",
    SITE,
    "Proteção contra clickjacking",
    problema="Site pode ser embutido em outro",
    severidades="baixa",
    impacto="Outro site pode carregar esta página em um quadro invisível e capturar cliques.",
    recomendacao="Use frame-ancestors na CSP ou X-Frame-Options.",
    referencia="CWE-1021",
)
@_com_cabecalhos
def _quadros(caso: Caso, web: Web) -> Resultado:
    diretivas = _diretivas(web.cabecalhos.get("content-security-policy", ""))
    ancestrais = diretivas.get("frame-ancestors")
    if ancestrais is not None and "*" not in ancestrais:
        return ok("Protegido por frame-ancestors na CSP.")
    if web.cabecalhos.get("x-frame-options", "").lower() in ("deny", "sameorigin"):
        return ok("Protegido por X-Frame-Options.")
    return falha(BAIXA, "Nem frame-ancestors nem X-Frame-Options.")


@regra(
    "WEB-06",
    SITE,
    "Tipo de arquivo respeitado",
    problema="Tipo de arquivo não é imposto",
    severidades="informativa",
    impacto="O navegador pode interpretar um arquivo enviado por usuário como script.",
    recomendacao="Envie X-Content-Type-Options: nosniff.",
    referencia="WHATWG Fetch",
)
@_com_cabecalhos
def _nosniff(caso: Caso, web: Web) -> Resultado:
    if web.cabecalhos.get("x-content-type-options", "").lower() == "nosniff":
        return ok("X-Content-Type-Options presente.")
    return falha(INFO, "Sem X-Content-Type-Options.")


@regra(
    "WEB-07",
    SITE,
    "Sem TLS antigo",
    problema="Aceita TLS 1.0 ou 1.1",
    severidades="média",
    impacto="TLS 1.0 e 1.1 foram aposentados e não atendem a exigências como o PCI DSS.",
    recomendacao="Aceite apenas TLS 1.2 e 1.3.",
    pergunta="Algum cliente ainda depende de TLS 1.0 ou 1.1? Quando serão desativados?",
    referencia="RFC 8996",
)
@_com_site
def _tls_antigo(caso: Caso, web: Web) -> Resultado:
    if not web.https:
        return nao_se_aplica("O site não responde em HTTPS.")
    if web.tls_antigo is None:
        return inconclusiva("Este computador não consegue testar versões antigas de TLS.")
    if web.tls_antigo:
        return falha(MEDIA, "O servidor aceita TLS 1.0 ou 1.1.")
    return ok("O servidor recusa TLS 1.0 e 1.1.")


@regra(
    "WEB-08",
    SITE,
    "Versão de software oculta",
    problema="Versão de software à mostra",
    severidades="baixa",
    impacto="A versão exata permite procurar falhas conhecidas sem nenhuma tentativa.",
    recomendacao="Oculte a versão nos cabeçalhos e mantenha o software atualizado.",
    pergunta="Com que frequência o servidor recebe atualizações de segurança?",
    referencia="CWE-200",
)
@_com_cabecalhos
def _versao(caso: Caso, web: Web) -> Resultado:
    nomes = ("server", "x-powered-by", "x-aspnet-version")
    expostas = [
        web.cabecalhos[n] for n in nomes if re.search(r"\d+\.\d+", web.cabecalhos.get(n, ""))
    ]
    if expostas:
        return falha(BAIXA, f"Os cabeçalhos informam: {enumerar(expostas)}.")
    return ok("Os cabeçalhos não informam versão.")


@regra(
    "WEB-09",
    SITE,
    "Cookies protegidos",
    problema="Cookies sem proteção",
    severidades="baixa",
    impacto="Cookie sem Secure trafega em HTTP. Sem HttpOnly, um script injetado rouba a sessão.",
    recomendacao="Marque cookies de sessão com Secure, HttpOnly e SameSite.",
    referencia="RFC 6265",
)
@_com_cabecalhos
def _cookies(caso: Caso, web: Web) -> Resultado:
    if not web.cookies:
        return nao_se_aplica("A página inicial não cria cookies.")
    problemas = []
    sem_secure = [c.nome for c in web.cookies if not c.seguro]
    sessao = re.compile(r"sess|auth|token|jwt|^sid$|login", re.IGNORECASE)
    abertos = [c.nome for c in web.cookies if not c.http_only and sessao.search(c.nome)]
    if sem_secure:
        problemas.append(f"sem Secure: {enumerar(sem_secure, 3)}")
    if abertos:
        problemas.append(f"de sessão sem HttpOnly: {enumerar(abertos, 3)}")
    if problemas:
        return falha(BAIXA, f"Cookies {'; '.join(problemas)}.")
    return ok(f"{len(web.cookies)} cookies na página inicial, todos com Secure.")


@regra(
    "WEB-10",
    SITE,
    "Canal para relatar falhas (security.txt)",
    problema="Sem canal válido para relatar falhas",
    severidades="baixa (vencido), informativa (ausente)",
    impacto="Quem encontra uma falha não sabe a quem avisar, e o aviso não chega.",
    recomendacao="Publique /.well-known/security.txt com contato e validade.",
    pergunta="Como alguém de fora avisa a empresa sobre uma falha de segurança?",
    referencia="RFC 9116",
)
@_com_site
def _security_txt(caso: Caso, web: Web) -> Resultado:
    if web.security_txt is None:
        return inconclusiva("Não foi possível consultar o security.txt.")
    if web.security_txt == "ok":
        return ok("security.txt publicado e válido.")
    if web.security_txt == "expirado":
        return falha(BAIXA, "O security.txt está vencido.")
    if web.security_txt == "sem contato":
        return falha(INFO, "O security.txt não informa contato.")
    return falha(INFO, "O site não publica security.txt.")


@regra(
    "WEB-11",
    SITE,
    "Autores do WordPress reservados",
    problema="Autores do WordPress à mostra",
    severidades="baixa",
    impacto="A lista de autores entrega nomes de usuário para tentativas de senha.",
    recomendacao="Bloqueie /wp-json/wp/v2/users para visitantes e exija segundo fator.",
    pergunta="O painel do WordPress exige segundo fator? Quem mantém os plugins atualizados?",
    referencia="CWE-200",
)
@_com_site
def _wordpress(caso: Caso, web: Web) -> Resultado:
    if not web.wordpress:
        return nao_se_aplica("O site não parece usar WordPress.")
    if web.wp_autores is None:
        return inconclusiva("O WordPress não respondeu à consulta.")
    if web.wp_autores == 0:
        return ok("A lista de autores não é pública.")
    quantos = "1 autor" if web.wp_autores == 1 else f"{web.wp_autores} autores"
    return falha(BAIXA, f"A API do WordPress lista {quantos} a qualquer visitante.")
