"""Fornecedor fictício para ver a ferramenta funcionando sem internet.

Os clientes de rede devolvem respostas gravadas no mesmo formato das fontes reais.
Coletores, regras e relatórios são os de verdade: só a rede é simulada.

Nada aqui existe. O domínio usa o TLD reservado `.example`, os IPs e o número de AS
são das faixas de documentação (RFC 5737 e RFC 5398) e o CNPJ da empresa é o exemplo
publicado pela Receita Federal.
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timedelta, timezone
from typing import Any

from b2brecon.coleta import Meios
from b2brecon.dns import ErroDNS, Registro, Resolvedor, RespostaDNS
from b2brecon.modelo import Contexto
from b2brecon.rede import ClienteAlvo, ClienteFontes, ErroFonte, InfoTLS, Resposta, Visita
from b2brecon.whois import ClienteWhois

DOMINIO = "aurora-transportes.example"
CNPJ_CONTRATO = "12ABC34501DE35"
CNPJ_ALHEIO = "ZZ.FIC.TIC/0001-08"
AGORA = datetime(2026, 12, 29, 21, 45, 34, tzinfo=timezone(timedelta(hours=-3)))

_CHAVE_DKIM = (
    "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDl0EpqWEraffdR45Xg/30dBoOXTzKilY9nDIRMxBSFn7OQuuigd"
    "/0L11rxqPepsw2v8c0AiGDeDtGKwgzNyQWR7PV5me58NsvBLCXdgn9wFuZCMmuzXLx6AX0ENRxb/izeWpuqFMPdt9"
    "kMJweccmo2wmh8Tze9uxKm0k4nekjn8wIDAQAB"
)

_RDAP = {
    "objectClassName": "domain",
    "ldhName": DOMINIO,
    "status": ["active"],
    "events": [
        {"eventAction": "registration", "eventDate": "2026-11-20T14:02:11Z"},
        {"eventAction": "last changed", "eventDate": "2026-11-20T14:02:11Z"},
        {"eventAction": "expiration", "eventDate": "2027-11-20T14:02:11Z"},
    ],
    "secureDNS": {"delegationSigned": False},
    "entities": [
        {
            "objectClassName": "entity",
            "roles": ["registrant"],
            "publicIds": [{"type": "cpf", "identifier": "***.000.000-**"}],
            "vcardArray": ["vcard", [["fn", {}, "text", "Fulano Ficticio de Tal"]]],
        },
        {
            "objectClassName": "entity",
            "roles": ["registrar"],
            "vcardArray": ["vcard", [["fn", {}, "text", "Registrador Fictício"]]],
        },
    ],
}

_RECEITA = {
    "cnpj": CNPJ_CONTRATO,
    "razao_social": "AURORA TRANSPORTES FICTICIA LTDA",
    "nome_fantasia": "AURORA LOG",
    "descricao_situacao_cadastral": "ATIVA",
    "data_situacao_cadastral": "2026-08-14",
    "data_inicio_atividade": "2026-08-14",
    "capital_social": 1000,
    "porte": "MICRO EMPRESA",
    "natureza_juridica": "Sociedade Empresária Limitada",
    "cnae_fiscal_descricao": "Transporte rodoviário de carga, exceto produtos perigosos e mudanças",
    "municipio": "CAMPINAS",
    "uf": "SP",
    "email": "contato@webmail.example",
    "opcao_pelo_mei": False,
    "identificador_matriz_filial": 1,
    "qsa": [
        {
            "nome_socio": "FULANO FICTICIO DE TAL",
            "qualificacao_socio": "Sócio-Administrador",
            "identificador_de_socio": 2,
            "data_entrada_sociedade": "2026-08-14",
        }
    ],
}

_CERTIFICADOS = [
    {
        "not_before": "2026-11-21T00:00:00",
        "name_value": "\n".join(
            [DOMINIO, *(f"{n}.{DOMINIO}" for n in ("www", "painel", "homolog", "loja", "nas"))]
        ),
    }
]

_PAGINA = f"""<!doctype html><html lang="pt-BR"><head>
<title>Aurora Transportes | Tradição desde 2009</title>
<link rel="stylesheet" href="/wp-content/themes/frete/style.css"></head>
<body><h1>Entregas em todo o Brasil desde 2009</h1>
<p>Carga fechada e fracionada, com rastreamento e seguro. Peça sua cotação.</p>
<footer>Aurora Transportes. CNPJ: {CNPJ_ALHEIO}</footer></body></html>"""

_FONTES: dict[str, Any] = {
    "https://data.iana.org/rdap/dns.json": {"services": [[["example"], ["https://rdap.example/"]]]},
    f"https://rdap.example/domain/{DOMINIO}": _RDAP,
    f"https://brasilapi.com.br/api/cnpj/v1/{CNPJ_CONTRATO}": _RECEITA,
    f"https://api.opencnpj.org/{CNPJ_CONTRATO}?datasets=ceis,cnep": {"ceis": None, "cnep": None},
    f"https://crt.sh/?q=%25.{DOMINIO}&output=json": _CERTIFICADOS,
}

_ZONA: dict[tuple[str, str], list[str]] = {
    (DOMINIO, "NS"): ["ns1.hospedagem.example", "ns2.hospedagem.example"],
    (DOMINIO, "MX"): ["aspmx.l.google.com"],
    (DOMINIO, "A"): ["192.0.2.10"],
    (DOMINIO, "TXT"): [
        "v=spf1 ip4:203.0.113.25 include:_spf.google.com include:envio.example ?all",
        "google-site-verification=exemplo",
        "facebook-domain-verification=exemplo",
    ],
    ("_spf.google.com", "TXT"): ["v=spf1 ip4:198.51.100.0/24 ~all"],
    ("envio.example", "TXT"): ["v=spf1 ip4:198.51.100.128/25 -all"],
    (f"_dmarc.{DOMINIO}", "TXT"): ["v=DMARC1; p=none"],
    (f"google._domainkey.{DOMINIO}", "TXT"): [f"v=DKIM1; k=rsa; p={_CHAVE_DKIM}"],
    (f"www.{DOMINIO}", "A"): ["192.0.2.10"],
    (f"painel.{DOMINIO}", "A"): ["203.0.113.25"],
    (f"homolog.{DOMINIO}", "A"): ["203.0.113.25"],
    (f"nas.{DOMINIO}", "A"): ["192.168.0.12"],
    ("2.0.192.origin.asn.cymru.com", "TXT"): ["64500 | 192.0.2.0/24 | ZZ | iana | 2010-01-01"],
    ("113.0.203.origin.asn.cymru.com", "TXT"): ["64501 | 203.0.113.0/24 | ZZ | iana | 2010-01-01"],
    ("AS64500.asn.cymru.com", "TXT"): ["64500 | ZZ | iana | 2010-01-01 | CLOUDFLARE - Exemplo, ZZ"],
    ("AS64501.asn.cymru.com", "TXT"): ["64501 | ZZ | iana | 2010-01-01 | HOSPEDAGEM - Exemplo, ZZ"],
}
_ORFAO = (f"loja.{DOMINIO}", "aurora-loja.plataforma.example")


class FontesSimuladas(ClienteFontes):
    def obter(self, url: str, **_: Any) -> Resposta:
        if "web.archive.org/cdx" in url:
            colunas = ["timestamp", "original"]
            copia = ["20261128103000", f"https://{DOMINIO}/"]
            return Resposta(200, url, json.dumps([colunas, copia]).encode())
        if "certspotter" in url:
            raise ErroFonte("HTTP 429, limite de consultas atingido")
        if "/web/20261128103000id_/" in url:
            return Resposta(200, url, _PAGINA.encode())
        if url not in _FONTES:
            raise ErroFonte("fonte não incluída na demonstração")
        return Resposta(200, url, json.dumps(_FONTES[url]).encode())


class DNSSimulado(Resolvedor):
    def consultar(self, nome: str, tipo: str) -> RespostaDNS:
        apelido, destino = _ORFAO
        if nome == apelido:
            return RespostaDNS(3, False, [Registro(nome, "CNAME", destino)])
        # Os IPs do mesmo /24 compartilham a resposta do Team Cymru.
        chave = nome.split(".", 1)[1] if "origin.asn" in nome else nome
        valores = _ZONA.get((chave, tipo), [])
        existe = valores or any(n == chave for n, _ in _ZONA)
        return RespostaDNS(0 if existe else 3, False, [Registro(nome, tipo, v) for v in valores])


class AlvoSimulado(ClienteAlvo):
    def visitar(self, url: str) -> Visita:
        if url.endswith("/wp-json/wp/v2/users?per_page=1"):
            return Visita(Resposta(200, url, b"[{}]", [("X-WP-Total", "3")]), [url], None)
        if url.endswith("security.txt"):
            return Visita(Resposta(404, url, b""), [url], None)
        cabecalhos = [
            ("Content-Type", "text/html; charset=utf-8"),
            ("Server", "nginx/1.18.0"),
            ("X-Powered-By", "PHP/7.4.33"),
            ("X-Frame-Options", "SAMEORIGIN"),
            ("Set-Cookie", "PHPSESSID=exemplo; path=/"),
        ]
        tls = InfoTLS("TLSv1.3", "TLS_AES_256_GCM_SHA384", "Let's Encrypt", "2027-02-19", 2)
        resposta = Resposta(200, url, _PAGINA.encode(), cabecalhos)
        return Visita(resposta, [url], tls if url.startswith("https:") else None)

    def aceita_tls_antigo(self, host: str) -> bool | None:
        return False


class WhoisSimulado(ClienteWhois):
    def perguntar(self, servidor: str, consulta: str) -> str:
        raise ErroFonte("fonte não incluída na demonstração")


def _sem_rede(host: str) -> list[str]:
    raise ErroDNS("a demonstração não usa a rede")


def montar(opcoes: argparse.Namespace) -> Meios:
    fontes = FontesSimuladas()
    return Meios(
        contexto=Contexto(
            alvo=DOMINIO,
            dominio=DOMINIO,
            ativo=True,
            cnpj=CNPJ_CONTRATO,
            fundacao=2009,
            contrato=150_000,
        ),
        fontes=fontes,
        dns=DNSSimulado(fontes),
        alvo=AlvoSimulado(_sem_rede),
        whois=WhoisSimulado(),
        agora=AGORA,
        mostrar_pessoais=opcoes.mostrar_pessoais,
    )
