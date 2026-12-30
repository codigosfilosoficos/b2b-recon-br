"""Autenticação de e-mail: SPF (RFC 7208), DKIM (RFC 6376) e DMARC (RFC 9989)."""

from __future__ import annotations

import base64
import binascii
import contextlib
import ipaddress
import re
from concurrent.futures import ThreadPoolExecutor

from b2brecon.coleta import Meios
from b2brecon.dns import ErroDNS, Resolvedor
from b2brecon.modelo import DMARC, SPF, ChaveDKIM, Email
from b2brecon.texto import limpar

# Não há como listar os seletores DKIM de um domínio. Estes são os padrões dos
# provedores mais usados; não achar nenhum não prova que falta DKIM.
SELETORES = tuple(
    """
    default dkim google k1 k2 k3 mail mailjet mandrill pm resend s1 s2 selector1 selector2
    smtp titan1 zmail zoho
    """.split()
)

_PROVEDORES = {
    "google.com": "Google Workspace",
    "googlemail.com": "Google Workspace",
    "outlook.com": "Microsoft 365",
    "mx.microsoft": "Microsoft 365",
    "zoho.com": "Zoho Mail",
    "zoho.eu": "Zoho Mail",
    "locaweb.com.br": "Locaweb",
    "uhserver.com": "UOL Host",
    "hostgator.com.br": "HostGator",
    "titan.email": "Titan",
    "secureserver.net": "GoDaddy",
    "kinghost.net": "KingHost",
    "umbler.com": "Umbler",
    "protonmail.ch": "Proton Mail",
    "mx.cloudflare.net": "Cloudflare Email Routing",
    "pphosted.com": "Proofpoint",
    "mimecast.com": "Mimecast",
    "amazonaws.com": "Amazon SES",
}

MAX_CONSULTAS_SPF = 10  # RFC 7208, seção 4.6.4
_RIGOR = {"none": 0, "quarantine": 1, "reject": 2}
_REBAIXA = {"reject": "quarantine", "quarantine": "none", "none": "none"}


def provedor(mx: list[str]) -> str | None:
    for servidor in mx:
        for sufixo, nome in _PROVEDORES.items():
            if servidor == sufixo or servidor.endswith("." + sufixo):
                return nome
    return None


def coletar(meios: Meios) -> Email:
    dominio, dns = meios.contexto.dominio, meios.dns
    email = Email()
    erros = []
    try:
        email.spf = coletar_spf(dns, dominio)
    except ErroDNS as erro:
        erros.append(erro)
    try:
        email.dmarc = coletar_dmarc(dns, dominio)
    except ErroDNS as erro:
        erros.append(erro)
    if len(erros) == 2:
        raise erros[0]
    with contextlib.suppress(ErroDNS):
        email.provedor = provedor(dns.valores(dominio, "MX"))

    def chave(seletor: str) -> ChaveDKIM | None:
        try:
            textos = dns.valores(f"{seletor}._domainkey.{dominio}", "TXT")
        except ErroDNS:
            return None
        return next((c for c in (ler_dkim(seletor, t) for t in textos) if c), None)

    with ThreadPoolExecutor(8) as grupo:
        email.dkim = [c for c in grupo.map(chave, meios.seletores_dkim or SELETORES) if c]

    email.mta_sts = _publica(dns, f"_mta-sts.{dominio}", "v=stsv1")
    email.tls_rpt = _publica(dns, f"_smtp._tls.{dominio}", "v=tlsrptv1")
    return email


def _publica(dns: Resolvedor, nome: str, prefixo: str) -> bool | None:
    try:
        return any(t.lower().startswith(prefixo) for t in dns.valores(nome, "TXT"))
    except ErroDNS:
        return None


# --- SPF ---------------------------------------------------------------------


def _registros_spf(textos: list[str]) -> list[str]:
    return [t for t in textos if re.match(r"v=spf1(?:\s|$)", t, re.IGNORECASE)]


def coletar_spf(dns: Resolvedor, dominio: str) -> SPF:
    spf = SPF(registros=[limpar(r, 1000) for r in _registros_spf(dns.valores(dominio, "TXT"))])
    if len(spf.registros) > 1:
        spf.erros.append(f"{len(spf.registros)} registros SPF publicados; a norma permite um")
    elif spf.registros:
        spf.politica = _percorrer(dns, dominio, spf.registros[0], spf, (dominio,))
        if spf.consultas > MAX_CONSULTAS_SPF:
            spf.erros.append(
                f"exige {spf.consultas} consultas DNS, e acima de {MAX_CONSULTAS_SPF} é ignorado"
            )
    return spf


def _percorrer(
    dns: Resolvedor, dominio: str, registro: str, spf: SPF, caminho: tuple[str, ...]
) -> str | None:
    """Conta as consultas do registro, inclusive as dos `include`, e acha a política."""
    topo = len(caminho) == 1
    politica: str | None = None
    redirecionar = ""
    for termo in registro.split()[1:]:
        if termo.lower().startswith("redirect="):
            redirecionar = termo.split("=", 1)[1]
            continue
        partes = re.fullmatch(r"([+\-~?]?)([a-z0-9]+)(?:[:/](.*))?", termo, re.IGNORECASE)
        if not partes:
            # "nome=valor" desconhecido é permitido e deve ser ignorado (seção 6).
            if topo and "=" not in termo:
                spf.erros.append(f"termo inválido: {limpar(termo, 60)}")
            continue
        qualificador, mecanismo, valor = partes.groups()
        mecanismo = mecanismo.lower()
        if mecanismo == "all":
            politica = qualificador or "+"
            break
        if mecanismo in ("ip4", "ip6"):
            if topo:
                _guardar_rede(spf, valor or "")
        elif mecanismo in ("include", "a", "mx", "ptr", "exists"):
            spf.consultas += 1
            if mecanismo == "include" and valor:
                if topo:
                    spf.inclui.append(limpar(valor.lower().rstrip("."), 253))
                _seguir(dns, valor, spf, caminho)
        elif topo:
            spf.erros.append(f"mecanismo desconhecido: {limpar(mecanismo, 40)}")

    # redirect= só vale quando não há "all".
    if politica is None and redirecionar:
        spf.consultas += 1
        return _seguir(dns, redirecionar, spf, caminho)
    return politica


def _seguir(dns: Resolvedor, nome: str, spf: SPF, caminho: tuple[str, ...]) -> str | None:
    nome = nome.lower().rstrip(".")
    if "%" in nome:
        return None  # macro: depende do remetente, não dá para resolver aqui
    if nome in caminho:
        spf.erros.append(f"inclusão circular de {limpar(nome, 80)}")
        return None
    if spf.consultas > 3 * MAX_CONSULTAS_SPF or len(caminho) > MAX_CONSULTAS_SPF:
        return None
    try:
        registros = _registros_spf(dns.valores(nome, "TXT"))
    except (ErroDNS, UnicodeError):
        spf.completo = False
        return None
    if not registros:
        spf.erros.append(f"{limpar(nome, 80)} é citado, mas não publica SPF")
        return None
    return _percorrer(dns, nome, registros[0], spf, (*caminho, nome))


def _guardar_rede(spf: SPF, valor: str) -> None:
    try:
        rede = ipaddress.ip_network(valor, strict=False)
    except ValueError:
        spf.erros.append(f"endereço inválido: {limpar(valor, 60)}")
    else:
        spf.redes.append(str(rede))


# --- DMARC -------------------------------------------------------------------


def _etiquetas(registro: str) -> dict[str, str]:
    pares = (parte.split("=", 1) for parte in registro.split(";") if "=" in parte)
    return {chave.strip().lower(): valor.strip() for chave, valor in pares}


def coletar_dmarc(dns: Resolvedor, dominio: str) -> DMARC:
    """Procura a política subindo a árvore do DNS, como define a seção 4.10 do RFC 9989."""
    repetido = False
    # A norma limita a subida a 8 consultas; um domínio registrável nunca chega a isso.
    partes = dominio.split(".")
    for nome in (".".join(partes[i:]) for i in range(len(partes))):
        textos = dns.valores(f"_dmarc.{nome}", "TXT")
        registros = [t for t in textos if re.match(r"v\s*=\s*DMARC1\s*(?:;|$)", t)]
        if len(registros) == 1:
            return interpretar_dmarc(registros[0], nome, dominio)
        if nome == dominio:
            repetido = len(registros) > 1
    return DMARC(repetido=repetido)


def interpretar_dmarc(registro: str, encontrado_em: str, dominio: str) -> DMARC:
    etiquetas = _etiquetas(registro)

    def politica(chave: str, padrao: str) -> str:
        valor = etiquetas.get(chave, "").lower()
        return valor if valor in _RIGOR else padrao

    propria = politica("p", "none")
    subdominios = politica("sp", propria)
    aplicada = propria if encontrado_em == dominio else subdominios
    teste = etiquetas.get("t", "n").lower() == "y"
    pct = etiquetas.get("pct", "100")
    return DMARC(
        registro=limpar(registro, 1000),
        encontrado_em=encontrado_em,
        politica=propria,
        subdominios=subdominios,
        efetiva=_REBAIXA[aplicada] if teste else aplicada,
        relatorios=bool(etiquetas.get("rua")),
        teste=teste,
        pct=int(pct) if re.fullmatch(r"\d{1,2}|100", pct) else 100,
    )


# --- DKIM --------------------------------------------------------------------


def ler_dkim(seletor: str, registro: str) -> ChaveDKIM | None:
    etiquetas = _etiquetas(registro)
    if not etiquetas.get("p"):
        return None  # sem "p" não é DKIM; "p" vazio é chave revogada
    algoritmo = etiquetas.get("k", "rsa").lower()
    try:
        dados = base64.b64decode(re.sub(r"\s", "", etiquetas["p"]), validate=True)
        bits = 256 if algoritmo == "ed25519" else bits_rsa(dados)
    except (binascii.Error, ValueError, IndexError):
        return None
    return ChaveDKIM(seletor, limpar(algoritmo, 20), bits)


def bits_rsa(der: bytes) -> int:
    """Tamanho do módulo de uma chave pública RSA em DER, sem biblioteca de criptografia."""

    def abrir(dados: bytes, esperado: int) -> tuple[bytes, bytes]:
        """Devolve o conteúdo do primeiro elemento ASN.1 e o que vem depois dele."""
        if dados[0] != esperado:
            raise ValueError("estrutura ASN.1 inesperada")
        tamanho, inicio = dados[1], 2
        if tamanho & 0x80:
            extras = tamanho & 0x7F
            tamanho = int.from_bytes(dados[2 : 2 + extras], "big")
            inicio += extras
        if inicio + tamanho > len(dados):
            raise ValueError("chave truncada")
        return dados[inicio : inicio + tamanho], dados[inicio + tamanho :]

    sequencia, inteiro, texto_de_bits = 0x30, 0x02, 0x03
    conteudo, _ = abrir(der, sequencia)
    if conteudo[0] == sequencia:  # SubjectPublicKeyInfo: algoritmo + chave em BIT STRING
        _, resto = abrir(conteudo, sequencia)
        embrulhada, _ = abrir(resto, texto_de_bits)
        conteudo, _ = abrir(embrulhada[1:], sequencia)
    modulo, _ = abrir(conteudo, inteiro)
    return int.from_bytes(modulo, "big").bit_length()
