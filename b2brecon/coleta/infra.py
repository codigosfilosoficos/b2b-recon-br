"""DNS do domínio, dono de cada IP e serviços de terceiros declarados."""

from __future__ import annotations

import ipaddress
import re
from concurrent.futures import ThreadPoolExecutor

from b2brecon.coleta import Meios
from b2brecon.coleta.superficie import e_interno
from b2brecon.dns import ErroDNS, Resolvedor
from b2brecon.modelo import DNS, IP
from b2brecon.texto import limpar

# Redes de quem fica na frente do site. O nome do AS é mais estável que a lista de IPs.
_CDNS = {
    "CLOUDFLARE": "Cloudflare",
    "FASTLY": "Fastly",
    "AKAMAI": "Akamai",
    "INCAPSULA": "Imperva",
    "SUCURI": "Sucuri",
    "AZION": "Azion",
    "GOCACHE": "GoCache",
    "CDN77": "CDN77",
    "BUNNY": "Bunny",
}

# Registros TXT que os serviços pedem para provar a posse do domínio.
_VERIFICACOES = {
    "1password-site-verification": "1Password",
    "adobe-idp-site-verification": "Adobe",
    "anthropic-domain-verification": "Anthropic",
    "apple-domain-verification": "Apple",
    "atlassian-domain-verification": "Atlassian",
    "canva-site-verification": "Canva",
    "cisco-ci-domain-verification": "Cisco",
    "docusign": "DocuSign",
    "dropbox-domain-verification": "Dropbox",
    "facebook-domain-verification": "Meta",
    "google-site-verification": "Google",
    "hubspot-developer-verification": "HubSpot",
    "miro-verification": "Miro",
    "mongodb-site-verification": "MongoDB",
    "ms": "Microsoft 365",
    "notion-domain-verification": "Notion",
    "onetrust-domain-verification": "OneTrust",
    "openai-domain-verification": "OpenAI",
    "postman-domain-verification": "Postman",
    "slack-domain-verification": "Slack",
    "stripe-verification": "Stripe",
    "zoom-domain-verification": "Zoom",
}
_INCLUI_SPF = {
    "google.com": "Google",
    "outlook.com": "Microsoft 365",
    "amazonses.com": "Amazon SES",
    "freshdesk.com": "Freshdesk",
    "hubspotemail.net": "HubSpot",
    "locaweb.com.br": "Locaweb",
    "mailgun.org": "Mailgun",
    "mandrillapp.com": "Mailchimp",
    "mcsv.net": "Mailchimp",
    "salesforce.com": "Salesforce",
    "sendgrid.net": "Twilio SendGrid",
    "zendesk.com": "Zendesk",
    "zoho.com": "Zoho",
}


def coletar_dns(meios: Meios) -> DNS:
    dns, dominio, alvo = meios.dns, meios.contexto.dominio, meios.contexto.alvo
    fatos = DNS()
    apice = dns.consultar(dominio, "NS")
    if not apice.nome_existe:
        return DNS(existe=False)
    fatos.ns = sorted(limpar(n, 253) for n in apice.valores("NS"))
    fatos.dnssec_validado = apice.autenticada

    # O site pode estar só no "www"; nesse caso é ele que interessa.
    for host in dict.fromkeys((alvo, f"www.{dominio}")):
        enderecos = dns.enderecos(host)
        if enderecos:
            fatos.ipv4 = [e for e in enderecos if ":" not in e]
            fatos.ipv6 = [e for e in enderecos if ":" in e]
            break

    registros = [r for r in dns.consultar(dominio, "MX").registros if r.tipo == "MX"]
    fatos.mx = [limpar(r.valor, 253) for r in sorted(registros, key=lambda r: r.preferencia)]
    if fatos.mx == [""]:  # "MX 0 ." declara que o domínio não recebe e-mail (RFC 7505)
        fatos.mx, fatos.mx_nulo = [], True

    try:
        fatos.caa = [limpar(c, 200) for c in dns.valores(dominio, "CAA")]
    except ErroDNS:
        fatos.caa = None
    return fatos


def coletar_ips(meios: Meios, enderecos: list[str]) -> list[IP]:
    """Descobre a rede de cada IP pelo DNS do Team Cymru, com uma consulta por /24 ou /48."""
    grupos: dict[str, list[str]] = {}
    for endereco in dict.fromkeys(enderecos):
        prefixo = 48 if ":" in endereco else 24
        grupos.setdefault(str(ipaddress.ip_network(f"{endereco}/{prefixo}", False)), []).append(
            endereco
        )
    with ThreadPoolExecutor(8) as grupo:
        donos = grupo.map(lambda ips: _dono(meios.dns, ips[0]), grupos.values())
        return [
            IP(endereco, dono.asn, dono.rede, dono.pais_registro, dono.cdn)
            for dono, ips in zip(donos, grupos.values())
            for endereco in ips
        ]


def _dono(dns: Resolvedor, endereco: str) -> IP:
    ip = IP(endereco)
    if e_interno(endereco):
        return ip
    consulta = ipaddress.ip_address(endereco).reverse_pointer
    consulta = consulta.replace(".in-addr.arpa", ".origin.asn.cymru.com")
    consulta = consulta.replace(".ip6.arpa", ".origin6.asn.cymru.com")
    try:
        # Formato: "13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11"
        origem = [c.strip() for c in (dns.valores(consulta, "TXT") or [""])[0].split("|")]
        numero = origem[0].split()[0] if origem[0] else ""
        if not numero.isdigit():
            return ip
        ip.asn = int(numero)
        ip.pais_registro = limpar(origem[2], 4) if len(origem) > 2 else ""
        # Formato: "13335 | US | arin | 2010-07-14 | CLOUDFLARENET - Cloudflare, Inc., US"
        nome = (dns.valores(f"AS{numero}.asn.cymru.com", "TXT") or [""])[0].split("|")[-1].strip()
        ip.rede = limpar(re.sub(r",\s*[A-Z]{2}$", "", nome), 80)
        ip.cdn = next((cdn for chave, cdn in _CDNS.items() if chave in ip.rede.upper()), None)
    except ErroDNS:
        pass
    return ip


def quartas_partes(meios: Meios, inclui_spf: list[str], provedor_email: str | None) -> list[str]:
    """Fornecedores do fornecedor que aparecem no DNS."""
    achados = {provedor_email} if provedor_email else set()
    try:
        textos = meios.dns.valores(meios.contexto.dominio, "TXT")
    except ErroDNS:
        textos = []
    for texto in textos:
        chave, _, resto = re.sub(r"\s*[=:]\s*", "=", texto, count=1).partition("=")
        for prefixo, nome in _VERIFICACOES.items():
            # Alguns serviços acrescentam um sufixo próprio: "servico-verification-a1b2=...".
            if resto and (chave.lower() == prefixo or chave.lower().startswith(prefixo + "-")):
                achados.add(nome)
    for incluido in inclui_spf:
        for sufixo, nome in _INCLUI_SPF.items():
            if incluido == sufixo or incluido.endswith("." + sufixo):
                achados.add(nome)
    # "Google" é redundante quando já se sabe que o e-mail é do Google Workspace.
    if "Google Workspace" in achados:
        achados.discard("Google")
    if "Zoho Mail" in achados:
        achados.discard("Zoho")
    return sorted(achados, key=str.lower)
