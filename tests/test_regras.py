"""Cada regra com um caso que passa, um que falha e um sem resposta."""

import unittest
from dataclasses import replace

from b2brecon import risco
from b2brecon.modelo import (
    DMARC,
    DNS,
    IP,
    SPF,
    ChaveDKIM,
    Contexto,
    Cookie,
    Email,
    Empresa,
    Fatos,
    GitHub,
    Historico,
    Registro,
    Sancao,
    Severidade,
    Situacao,
    Socio,
    Subdominio,
    Superficie,
    Verificacao,
    Web,
)
from b2brecon.regras import CATALOGO, avaliar
from b2brecon.regras.base import SEM_SITE
from tests.apoio import AGORA, CNPJ_A, CNPJ_B

INFO, BAIXA, MEDIA, ALTA, CRITICA = Severidade
OK, DUVIDA = "ok", "duvida"
PULADA, NAO_SE_APLICA = "pulada", "nao_se_aplica"


def registro(**x):
    base = {"criado": "2015-01-01", "expira": "2028-01-01", "situacoes": ["active"]}
    return Registro("RDAP", **{**base, **x})


def empresa(**x):
    base = {
        "cnpj": CNPJ_A, "razao_social": "EMPRESA LTDA", "nome_fantasia": "", "situacao": "ATIVA",
        "situacao_desde": "2015-01-01", "situacao_motivo": "", "situacao_especial": "",
        "abertura": "2015-01-01", "capital": 100_000.0, "porte": "", "natureza": "",
        "atividade": "", "municipio": "", "uf": "", "mei": False, "matriz": True,
        "socios": [],
    }  # fmt: skip
    return Empresa(**{**base, **x})


def dns(**x):
    base = {"ipv4": ["192.0.2.1"], "ns": ["a.x", "b.x"], "mx": ["mx.x"], "caa": ["issue x"]}
    return DNS(**{**base, **x})


def spf(politica="-", **x):
    return SPF(**{"registros": ["v=spf1"], "politica": politica, "consultas": 2, **x})


def dmarc(politica="reject", **x):
    base = {"registro": "v=DMARC1", "encontrado_em": "empresa.com.br", "politica": politica}
    base.update(efetiva=politica, subdominios=politica, relatorios=True)
    return DMARC(**{**base, **x})


def email(**x):
    return Email(**{"spf": spf(), "dmarc": dmarc(), "mta_sts": True, **x})


def web(cabecalhos=None, **x):
    base = {"status": 200, "https": True, "tls_versao": "TLSv1.3", "tls_emissor": "AC"}
    base.update(tls_expira="2027-03-01", http_redireciona=True, tls_antigo=False)
    return Web(**{**base, "cabecalhos": cabecalhos or {}, **x})


def sub(nome, papel=None, cobre=(), **x):
    completos = [f"{n}.empresa.com.br" for n in cobre]
    base = {"ips": ["192.0.2.9"], "papel": papel, "cobre": completos}
    return Subdominio(f"{nome}.empresa.com.br", **{**base, **x})


def subs(*ativos, **x):
    n = len(ativos)
    base = {"total": n, "analisados": n, "ativos": list(ativos), "fontes": ["crt.sh"]}
    return Superficie(**{**base, **x})


def verificar(regra, fatos=None, **contexto):
    contexto = {"alvo": "empresa.com.br", "dominio": "empresa.com.br", "ativo": True, **contexto}
    return next(v for v in avaliar(fatos or Fatos(), Contexto(**contexto), AGORA) if v.id == regra)


def julgar(regra, fatos=None, **contexto):
    v = verificar(regra, fatos, **contexto)
    if v.situacao is Situacao.FALHA:
        return v.severidade
    return {Situacao.OK: OK, Situacao.INCONCLUSIVA: DUVIDA}.get(v.situacao, v.situacao.value)


class Regras(unittest.TestCase):
    def conferir(self, regra, casos):
        for i, (esperado, fatos, *contexto) in enumerate(casos):
            with self.subTest(regra=regra, caso=i):
                self.assertEqual(julgar(regra, Fatos(**fatos), **(contexto or [{}])[0]), esperado)

    def test_dominio(self):
        self.conferir(
            "DOM-01",
            [
                (ALTA, {"registro": registro(criado="2026-12-10")}),
                (MEDIA, {"registro": registro(criado="2026-10-10")}),
                (BAIXA, {"registro": registro(criado="2026-03-10")}),
                (OK, {"registro": registro()}),
                (DUVIDA, {"registro": registro(criado=None)}),
                (DUVIDA, {}),
                (NAO_SE_APLICA, {}, {"plataforma": "vercel.app"}),
            ],
        )
        self.conferir(
            "DOM-02",
            [
                (ALTA, {"registro": registro(expira="2026-12-01")}),
                (MEDIA, {"registro": registro(expira="2027-01-10")}),
                (OK, {"registro": registro()}),
                (NAO_SE_APLICA, {"registro": registro(expira=None)}),
            ],
        )
        self.conferir(
            "DOM-03",
            [
                (ALTA, {"registro": registro(situacoes=["client hold"])}),
                (ALTA, {"registro": registro(situacoes=["nicbr inactive court order"])}),
                (OK, {"registro": registro()}),
                (DUVIDA, {"registro": registro(situacoes=[])}),
            ],
        )
        self.conferir(
            "DOM-04",
            [
                (BAIXA, {"registro": registro(titular_tipo="cpf")}),
                (OK, {"registro": registro(titular_tipo="cnpj", titular_cnpj=CNPJ_A)}),
                (NAO_SE_APLICA, {"registro": registro()}),
            ],
        )
        de_a = {"registro": registro(titular_tipo="cnpj", titular_cnpj=CNPJ_A)}
        self.conferir(
            "DOM-05",
            [
                (MEDIA, de_a, {"cnpj": CNPJ_B}),
                (OK, de_a, {"cnpj": CNPJ_A}),
                (PULADA, de_a),
                (NAO_SE_APLICA, {"registro": registro()}, {"cnpj": CNPJ_A}),
            ],
        )
        com = {"dominio": "empresa.com"}
        travado = registro(situacoes=["client transfer prohibited"])
        self.conferir(
            "DOM-06",
            [
                (BAIXA, {"registro": registro()}, com),
                (OK, {"registro": travado}, com),
                (NAO_SE_APLICA, {"registro": registro()}),
            ],
        )
        self.conferir("DOM-07", [(MEDIA, {}, {"plataforma": "vercel.app"}), (OK, {})])

    def test_empresa(self):
        self.conferir(
            "EMP-01",
            [
                (OK, {"empresa": empresa()}),
                (CRITICA, {"empresa": empresa(situacao="BAIXADA")}),
                (CRITICA, {"empresa": empresa(situacao="INAPTA")}),
                (ALTA, {"empresa": empresa(situacao="SUSPENSA")}),
                (DUVIDA, {"empresa": empresa(situacao="")}),
                (MEDIA, {"empresa_inexistente": True}),
                (DUVIDA, {}),
            ],
        )
        inapta = empresa(situacao="INAPTA", situacao_motivo="OMISSAO DE DECLARACOES")
        self.assertEqual(
            verificar("EMP-01", Fatos(empresa=inapta)).evidencia,
            "Situação cadastral inapta desde 01/01/2015 (omissao de declaracoes).",
        )
        self.conferir(
            "EMP-02",
            [
                (MEDIA, {"empresa": empresa(abertura="2026-09-01")}),
                (BAIXA, {"empresa": empresa(abertura="2026-02-01")}),
                (OK, {"empresa": empresa()}),
            ],
        )
        self.conferir(
            "EMP-03",
            [
                (ALTA, {"empresa": empresa(razao_social="X SA EM RECUPERACAO JUDICIAL")}),
                (ALTA, {"empresa": empresa(situacao_especial="Falido")}),
                (OK, {"empresa": empresa()}),
            ],
        )
        entrou = [
            Socio("A.", "Sócio", "2026-11-20", True),
            Socio("B.", "Sócio", "2015-01-01", True),
        ]
        self.conferir(
            "EMP-04",
            [
                (BAIXA, {"empresa": empresa(socios=entrou)}),
                (OK, {"empresa": empresa(socios=entrou[1:])}),
                (OK, {"empresa": empresa(socios=entrou[:1], abertura="2026-11-20")}),
                (NAO_SE_APLICA, {"empresa": empresa()}),
            ],
        )
        self.conferir(
            "EMP-05",
            [
                (MEDIA, {"empresa": empresa(capital=1000.0)}, {"contrato": 200_000}),
                (BAIXA, {"empresa": empresa(capital=5000.0)}, {"contrato": 200_000}),
                (OK, {"empresa": empresa()}, {"contrato": 200_000}),
                (PULADA, {"empresa": empresa()}),
                (DUVIDA, {"empresa": empresa(capital=None)}, {"contrato": 1}),
            ],
        )
        associacao, contrato = {"natureza_codigo": 3999, "capital": 0.0}, {"contrato": 200_000}
        self.conferir(
            "EMP-05",
            [
                (NAO_SE_APLICA, {"empresa": empresa(**associacao)}, contrato),
                (NAO_SE_APLICA, {"empresa": empresa(natureza_codigo=1015, capital=None)}, contrato),
                (MEDIA, {"empresa": empresa(natureza_codigo=2062, capital=0.0)}, contrato),
                (MEDIA, {"empresa": empresa(natureza_codigo=3999, capital=500.0)}, contrato),
            ],
        )
        self.conferir(
            "EMP-06",
            [
                (CRITICA, {"sancoes": [Sancao("CEIS", "x", "y", "2024-01-01", None)]}),
                (CRITICA, {"sancoes": [Sancao("CNEP", "", "", None, "2026-12-29")]}),
                (BAIXA, {"sancoes": [Sancao("CEIS", "x", "y", None, "2020-01-01")]}),
                (OK, {"sancoes": []}),
                (DUVIDA, {}),
            ],
        )

    def test_email(self):
        sem_spf = SPF(registros=[])
        sem_mx = dns(mx=[])
        self.conferir(
            "EML-01",
            [
                (OK, {"email": email()}),
                (MEDIA, {"email": email(spf=sem_spf), "dns": dns()}),
                (BAIXA, {"email": email(spf=sem_spf), "dns": sem_mx}),
                (MEDIA, {"email": email(spf=spf(erros=["x"]))}),
                (DUVIDA, {"email": email(spf=spf(completo=False))}),
                (DUVIDA, {"email": email(spf=None)}),
                (DUVIDA, {}),
                (NAO_SE_APLICA, {"email": email(spf=sem_spf), "dns": DNS(existe=False)}),
            ],
        )
        self.conferir(
            "EML-02",
            [
                (ALTA, {"email": email(spf=spf("+"))}),
                (MEDIA, {"email": email(spf=spf("?"))}),
                (MEDIA, {"email": email(spf=spf(None))}),
                (DUVIDA, {"email": email(spf=spf(None, completo=False))}),
                (OK, {"email": email(spf=spf("~"))}),
                (NAO_SE_APLICA, {"email": email(spf=sem_spf)}),
            ],
        )
        self.conferir(
            "EML-03",
            [
                (OK, {"email": email()}),
                (OK, {"email": email(dmarc=dmarc("quarantine"))}),
                (MEDIA, {"email": email(dmarc=dmarc("none"))}),
                (MEDIA, {"email": email(dmarc=DMARC())}),
                (ALTA, {"email": email(dmarc=DMARC(), spf=sem_spf)}),
                (ALTA, {"email": email(dmarc=DMARC(repetido=True), spf=spf("?"))}),
                (BAIXA, {"email": email(dmarc=DMARC()), "dns": sem_mx}),
                (DUVIDA, {"email": email(dmarc=None)}),
            ],
        )
        self.conferir(
            "EML-04",
            [
                (OK, {"email": email()}),
                (MEDIA, {"email": email(dmarc=dmarc(subdominios="none"))}),
                (BAIXA, {"email": email(dmarc=dmarc(relatorios=False))}),
                (INFO, {"email": email(dmarc=dmarc(pct=50))}),
                (NAO_SE_APLICA, {"email": email(dmarc=DMARC())}),
            ],
        )
        self.conferir(
            "EML-05",
            [
                (ALTA, {"email": email(dkim=[ChaveDKIM("a", "rsa", 512)])}),
                (BAIXA, {"email": email(dkim=[ChaveDKIM("a", "rsa", 1024)])}),
                (OK, {"email": email(dkim=[ChaveDKIM("a", "ed25519", 256)])}),
                (DUVIDA, {"email": email()}),  # não achar seletor não prova nada
            ],
        )
        self.conferir(
            "EML-06",
            [
                (OK, {"email": email()}),
                (INFO, {"email": email(mta_sts=False)}),
                (NAO_SE_APLICA, {"email": email(), "dns": sem_mx}),
            ],
        )

    def test_cnpj_a_vista(self):
        passivo = {"ativo": False}
        self.conferir(
            "EMP-07",
            [
                (OK, {"cnpjs_no_site": [CNPJ_A]}),
                (INFO, {"cnpjs_no_site": [], "cnpj_consultado": CNPJ_A, "registro": registro()}),
                (INFO, {"cnpjs_no_site": []}),  # o registro não respondeu
                (BAIXA, {"cnpjs_no_site": [], "registro": registro()}),
                (DUVIDA, {}),
                (DUVIDA, {}, passivo),
                (DUVIDA, {"historico": Historico("2020-01-01", "2024-01-01")}, passivo),
                (PULADA, {"historico": Historico()}, passivo),
            ],
        )

    def test_sem_empresa_diz_o_motivo_certo(self):
        for fatos, trecho in (
            (Fatos(), "--cnpj"),
            (Fatos(cnpj_consultado=CNPJ_A), "falhou"),
            (Fatos(cnpj_consultado=CNPJ_A, empresa_inexistente=True), "não consta"),
        ):
            with self.subTest(trecho):
                self.assertIn(trecho, verificar("EMP-02", fatos).evidencia)
        fatos = Fatos(registro=registro())
        self.assertIn("comparar: abertura do CNPJ.", verificar("COR-03", fatos).evidencia)

    def test_rede(self):
        self.conferir(
            "DNS-01",
            [
                (OK, {"dns": dns()}),
                (MEDIA, {"dns": dns(ns=["a.x"])}),
                (ALTA, {"dns": DNS(existe=False)}),
                (DUVIDA, {}),
            ],
        )
        self.conferir(
            "DNS-02",
            [
                (OK, {"dns": dns(dnssec_validado=True)}),
                (OK, {"registro": registro(delegacao_assinada=True)}),
                (INFO, {"dns": dns(), "registro": registro(delegacao_assinada=False)}),
                (DUVIDA, {"dns": dns()}),
            ],
        )
        self.conferir(
            "DNS-03",
            [(OK, {"dns": dns()}), (INFO, {"dns": dns(caa=[])}), (DUVIDA, {"dns": dns(caa=None)})],
        )
        com_curinga = {"superficie": subs(certificado_curinga=True)}
        www = {"superficie": subs(sub("www"))}
        orfao = sub("loja", ips=[], cname="sumiu.app", orfao=True)
        interno = sub("hml", "teste", ips=["10.0.0.1"], interno=True)
        de_teste, painel = sub("hml", "teste"), sub("vpn", "administracao")
        # O curinga cobre "hml" e "vpn", que podem ter sido apagados há anos.
        duvidoso = sub("*", cobre=["hml", "vpn", "www"])
        casos = {
            "DNS-04": [(ALTA, {"superficie": subs(orfao)})],
            "DNS-05": [(BAIXA, {"superficie": subs(interno)})],
            "DNS-06": [
                (BAIXA, {"superficie": subs(de_teste, duvidoso)}),
                (BAIXA, {"superficie": subs(sub("*.hml", "teste", cobre=["a.hml"]))}),
                (DUVIDA, {"superficie": subs(duvidoso)}),
                (OK, {"superficie": subs(interno)}),
            ],
            "DNS-07": [
                (BAIXA, {"superficie": subs(painel)}),
                (DUVIDA, {"superficie": subs(duvidoso)}),
                (OK, {"superficie": subs(de_teste)}),
            ],
        }
        for regra, proprios in casos.items():
            comuns = [(OK, www), (OK, {"superficie": subs()}), (DUVIDA, com_curinga), (DUVIDA, {})]
            self.conferir(regra, proprios + comuns)

    def test_nomes_do_mesmo_ambiente_viram_uma_contagem(self):
        def curinga(nome):
            return sub(f"*.{nome}", "teste", cobre=[f"a.{nome}", f"b.{nome}"])

        # O que só responde pelo curinga pode não existir, então não entra na conta.
        casos = {
            "qa": [sub("qa", "teste")],
            "*.dev": [curinga("dev")],
            "hml (2 nomes)": [sub("c.hml", "teste"), sub("d.hml", "teste")],
            "hml (1 nome e curinga)": [curinga("hml"), sub("c.hml", "teste")],
            "hml (2 nomes e curinga)": [
                curinga("hml"), sub("c.hml", "teste"), sub("d.hml", "teste"),
            ],
            "hml (curinga)": [curinga("hml"), curinga("x.hml")],
        }  # fmt: skip
        for esperado, ativos in casos.items():
            with self.subTest(esperado):
                evidencia = verificar("DNS-06", Fatos(superficie=subs(*ativos))).evidencia
                nome, _, conta = esperado.partition(" ")
                completo = f"{nome}.empresa.com.br {conta}".strip()
                self.assertEqual(
                    evidencia, f"Nomes de ambiente de teste ativos no DNS: {completo}."
                )

    def test_ambiente_maior_aparece_primeiro(self):
        ativos = [sub("dev", "teste"), *(sub(f"{n}.qa", "teste") for n in "xyz")]
        evidencia = verificar("DNS-06", Fatos(superficie=subs(*ativos))).evidencia
        self.assertIn("qa.empresa.com.br (3 nomes) e dev.empresa.com.br.", evidencia)

    def test_lista_parcial_aparece_na_evidencia(self):
        for parcial in (True, False):
            fatos = Fatos(superficie=subs(sub("www"), parcial=parcial))
            self.assertEqual("parcial" in verificar("DNS-04", fatos).evidencia, parcial)

    def test_fora_da_cdn(self):
        na_cdn = IP("192.0.2.1", 13335, "CLOUDFLARENET", "", "Cloudflare")
        fora = IP("192.0.2.9", 64500, "HOSPEDAGEM")
        self.conferir(
            "DNS-08",
            [
                (BAIXA, {"dns": dns(), "ips": [na_cdn, fora], "superficie": subs(sub("mail"))}),
                (
                    BAIXA,
                    {
                        "dns": dns(),
                        "ips": [na_cdn, fora],
                        "email": email(spf=spf(redes=["192.0.2.9/32"])),
                    },
                ),
                (OK, {"dns": dns(), "ips": [na_cdn], "superficie": subs()}),
                (NAO_SE_APLICA, {"dns": dns(), "ips": [IP("192.0.2.1", 64500, "X")]}),
                (DUVIDA, {"dns": dns()}),
            ],
        )

    def test_site(self):
        self.conferir("WEB-01", [(PULADA, {"web": web()}, {"ativo": False}), (DUVIDA, {})])
        self.conferir(
            "WEB-01",
            [
                (OK, {"web": web()}),
                (ALTA, {"web": web(https=False)}),
                (ALTA, {"web": web(tls_erro="certificate has expired", tls_erro_codigo=10)}),
                (MEDIA, {"web": web(tls_erro="unable to get local issuer", tls_erro_codigo=20)}),
                (MEDIA, {"web": web(tls_expira="2027-01-02")}),
            ],
        )
        self.conferir(
            "WEB-02",
            [
                (OK, {"web": web()}),
                (MEDIA, {"web": web(http_redireciona=False)}),
                (DUVIDA, {"web": web(http_redireciona=None)}),
            ],
        )
        self.conferir(
            "WEB-07",
            [
                (OK, {"web": web()}),
                (MEDIA, {"web": web(tls_antigo=True)}),
                (DUVIDA, {"web": web(tls_antigo=None)}),
            ],
        )
        self.conferir(
            "WEB-10",
            [
                (OK, {"web": web(security_txt="ok")}),
                (BAIXA, {"web": web(security_txt="expirado")}),
                (INFO, {"web": web(security_txt="ausente")}),
                (DUVIDA, {"web": web()}),
            ],
        )
        self.conferir(
            "WEB-11",
            [
                (NAO_SE_APLICA, {"web": web()}),
                (BAIXA, {"web": web(wordpress=True, wp_autores=3)}),
                (OK, {"web": web(wordpress=True, wp_autores=0)}),
                (DUVIDA, {"web": web(wordpress=True)}),
            ],
        )

    def test_cabecalhos(self):
        casos = {
            "WEB-03": [
                (OK, {"strict-transport-security": "max-age=31536000; includeSubDomains"}),
                (BAIXA, {"strict-transport-security": "max-age=300"}),
                (BAIXA, {}),
            ],
            "WEB-04": [
                (OK, {"content-security-policy": "default-src 'self'"}),
                (OK, {"content-security-policy": "script-src 'nonce-a' 'unsafe-inline'"}),
                (OK, {"content-security-policy": "script-src 'nonce-a' 'strict-dynamic' https:"}),
                (INFO, {"content-security-policy": "script-src 'self' 'unsafe-inline'"}),
                (INFO, {"content-security-policy": "default-src *"}),
                (INFO, {"content-security-policy": "upgrade-insecure-requests"}),
                (BAIXA, {"content-security-policy-report-only": "default-src 'self'"}),
                (BAIXA, {}),
            ],
            "WEB-05": [
                (OK, {"x-frame-options": "DENY"}),
                (OK, {"content-security-policy": "frame-ancestors 'none'"}),
                (BAIXA, {"content-security-policy": "frame-ancestors *"}),
                (BAIXA, {}),
            ],
            "WEB-06": [(OK, {"x-content-type-options": "nosniff"}), (INFO, {})],
            "WEB-08": [(OK, {"server": "nginx"}), (BAIXA, {"server": "nginx/1.18.0"})],
        }
        for regra, lista in casos.items():
            self.conferir(regra, [(esperado, {"web": web(c)}) for esperado, c in lista])
            # Página de bloqueio não representa o site.
            self.conferir(regra, [(DUVIDA, {"web": web(status=403)})])
            self.conferir(regra, [(DUVIDA, {"web": web(parada="em excesso")})])

    def test_cookies(self):
        self.conferir(
            "WEB-09",
            [
                (NAO_SE_APLICA, {"web": web()}),
                (OK, {"web": web(cookies=[Cookie("tema", True, False, "lax")])}),
                (BAIXA, {"web": web(cookies=[Cookie("tema", False, True, "")])}),
                (BAIXA, {"web": web(cookies=[Cookie("PHPSESSID", True, False, "")])}),
            ],
        )

    def test_cruzamentos(self):
        de_a = registro(titular_tipo="cnpj", titular_cnpj=CNPJ_A)
        self.conferir(
            "COR-01",
            [
                (ALTA, {"cnpjs_no_site": [CNPJ_B]}, {"cnpj": CNPJ_A}),
                (OK, {"cnpjs_no_site": [CNPJ_B, CNPJ_A]}, {"cnpj": CNPJ_A}),
                (ALTA, {"cnpjs_no_site": [CNPJ_B], "registro": de_a}),
                (OK, {"cnpjs_no_site": [CNPJ_A], "registro": de_a}),
                (OK, {"cnpjs_no_site": [CNPJ_A]}),
                (NAO_SE_APLICA, {"cnpjs_no_site": []}),
                (DUVIDA, {}),
            ],
        )
        antiga = {"registro": registro(criado="2020-05-01"), "historico": Historico("2021-01-01")}
        self.conferir(
            "COR-02",
            [
                (MEDIA, antiga, {"fundacao": 2009}),
                (BAIXA, antiga, {"fundacao": 2018}),
                (OK, antiga, {"fundacao": 2019}),
                (PULADA, antiga),
                (DUVIDA, {}, {"fundacao": 2009}),
            ],
        )
        self.conferir(
            "COR-03",
            [
                (INFO, {"registro": registro(criado="2001-01-01"), "empresa": empresa()}),
                (OK, {"registro": registro(), "empresa": empresa()}),
                (DUVIDA, {"registro": registro()}),
            ],
        )

    def test_toda_regra_tem_caso_de_teste(self):
        import pathlib
        import re

        texto = pathlib.Path(__file__).read_text(encoding="utf-8")
        testadas = set(re.findall(r'"([A-Z]{3}-\d\d)"', texto))
        self.assertEqual({r.id for r in CATALOGO} - testadas, set())

    def test_sem_nenhum_fato_nada_e_aprovado_nem_reprovado(self):
        contexto = Contexto("empresa.com.br", "empresa.com.br", ativo=True)
        conclusivas = [
            v.id
            for v in avaliar(Fatos(), contexto, AGORA)
            if v.situacao in (Situacao.OK, Situacao.FALHA)
        ]
        self.assertEqual(conclusivas, ["DOM-07"])  # "tem domínio próprio" vem do nome

    def test_so_com_o_cnpj_o_resto_fica_sem_resposta(self):
        fatos = Fatos(empresa=empresa(), sancoes=[], cnpj_consultado=CNPJ_A)
        contexto = Contexto("12.ABC.345/01DE-35", "", ativo=True, cnpj=CNPJ_A, fundacao=2015)
        verificacoes = avaliar(fatos, contexto, AGORA)
        respondidas = [v.id for v in verificacoes if v.situacao is Situacao.OK]
        self.assertEqual(respondidas, ["EMP-01", "EMP-02", "EMP-03", "EMP-06", "COR-02"])
        sem_site = {v.id for v in verificacoes if v.evidencia == SEM_SITE}
        self.assertTrue({"DOM-07", "EML-01", "DNS-01", "WEB-01", "EMP-07", "COR-03"} <= sem_site)
        self.assertEqual(risco.nivel(verificacoes), "inconclusivo")


def verificacao(situacao, severidade=INFO, indicio=False, regra="X"):
    return Verificacao(regra, "", "", situacao, "", severidade, indicio)


class Risco(unittest.TestCase):
    def falhas(self, *severidades, indicio=False):
        return [verificacao(Situacao.FALHA, s, indicio) for s in severidades]

    def test_muitos_achados_leves_nao_passam_de_um_grave(self):
        self.assertLess(risco.indice(self.falhas(*[BAIXA] * 10)), risco.indice(self.falhas(ALTA)))

    def test_indicio_pesa_menos_que_prova(self):
        self.assertLess(
            risco.indice(self.falhas(ALTA, indicio=True)), risco.indice(self.falhas(ALTA))
        )

    def test_fica_entre_0_e_100(self):
        self.assertEqual(risco.indice([]), 0)
        self.assertLessEqual(risco.indice(self.falhas(*[CRITICA] * 50)), 100)

    def test_achado_critico_comprovado_decide_o_nivel(self):
        aprovadas = [verificacao(Situacao.OK)] * 30
        self.assertEqual(risco.nivel(aprovadas + self.falhas(CRITICA)), "critico")
        self.assertNotEqual(risco.nivel(aprovadas + self.falhas(CRITICA, indicio=True)), "critico")

    def test_risco_baixo_exige_empresa_ativa_e_cobertura(self):
        aprovadas = [verificacao(Situacao.OK)] * 5
        empresa_ativa = verificacao(Situacao.OK, regra="EMP-01")
        nao_consta = verificacao(Situacao.FALHA, MEDIA, indicio=True, regra="EMP-01")
        sem_cnpj = verificacao(Situacao.INCONCLUSIVA, regra="EMP-01")
        duvidas = [verificacao(Situacao.INCONCLUSIVA)] * 9
        self.assertEqual(risco.nivel([*aprovadas, empresa_ativa]), "baixo")
        for lista in (
            [*aprovadas, sem_cnpj],
            [*aprovadas, nao_consta],
            [empresa_ativa, *aprovadas, *duvidas],
        ):
            self.assertEqual(risco.nivel(lista), "inconclusivo")

    def test_verificacao_pulada_nao_conta_na_cobertura(self):
        lista = [verificacao(Situacao.OK), verificacao(Situacao.PULADA)]
        self.assertEqual(risco.cobertura(lista), 100)

    def test_linha_do_tempo_em_ordem(self):
        fatos = Fatos(
            registro=registro(),
            empresa=empresa(abertura="2012-01-01", situacao="BAIXADA", situacao_desde="2020-01-01"),
            github=GitHub("x", "pessoa", "2018-01-01", 1),
        )
        eventos = risco.linha_do_tempo(fatos, AGORA)
        self.assertEqual([e.data for e in eventos], sorted(e.data for e in eventos))
        self.assertEqual(eventos[0].texto, "CNPJ aberto na Receita")
        self.assertIn("CNPJ passa a baixada", [e.texto for e in eventos])
        self.assertTrue(eventos[-1].futuro)

    def test_falha_usa_o_titulo_do_problema(self):
        fatos = Fatos(empresa=empresa(situacao="BAIXADA"))
        contexto = Contexto("empresa.com.br", "empresa.com.br")
        v = next(v for v in avaliar(fatos, contexto, AGORA) if v.id == "EMP-01")
        self.assertEqual(v.titulo, "CNPJ irregular ou não localizado")
        fatos = replace(fatos, empresa=empresa())
        v = next(v for v in avaliar(fatos, contexto, AGORA) if v.id == "EMP-01")
        self.assertEqual(v.titulo, "CNPJ ativo")
