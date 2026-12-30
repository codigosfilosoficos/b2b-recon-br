"""Coletores com respostas no formato das fontes reais."""

import unittest

from b2brecon import cnpj
from b2brecon.coleta import (
    correio,
    empresa,
    github,
    infra,
    procura,
    registro,
    superficie,
    web,
)
from b2brecon.dns import ErroDNS, Registro, RespostaDNS
from b2brecon.dominio import classificar
from b2brecon.modelo import Sancao
from b2brecon.rede import ErroFonte, InfoTLS, NaoEncontrado, PortaFechada, Resposta, Visita
from tests.apoio import CNPJ_A, CNPJ_B, AlvoFalso, montar

D = "empresa.com.br"

RDAP_BR = {
    "ldhName": D,
    "status": ["active"],
    "events": [
        {"eventAction": "registration", "eventDate": "2009-05-28T12:00:00Z"},
        {"eventAction": "last changed", "eventDate": "2025-01-02T03:04:05Z"},
        {"eventAction": "expiration", "eventDate": "2027-05-28T12:00:00Z"},
    ],
    "secureDNS": {"delegationSigned": True},
    "entities": [
        {
            "roles": ["registrant"],
            "publicIds": [{"type": "cnpj", "identifier": "12.ABC.345/01DE-35"}],
            "vcardArray": [
                "vcard",
                [["version", {}, "text", "4.0"], ["fn", {}, "text", "EMPRESA"]],
            ],
        }
    ],
}

WHOIS_BR_CPF = """
% Copyright (c) Nic.br
domain:      empresa.com.br
owner:       Maria da Silva
ownerid:     ***.456.789-**
nserver:     a.dns.br
created:     20090528 #5555555
changed:     20250102
expires:     20270528
status:      published
"""

WHOIS_GTLD = """
   Domain Name: EMPRESA.IO
   Updated Date: 2025-01-02T03:04:05Z
   Creation Date: 2009-05-28T12:00:00Z
   Registry Expiry Date: 2027-05-28T12:00:00Z
   Registrar: Registrador Ltda.
   Registrar URL: http://registrador.example
   Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited
"""


class RegistroDoDominio(unittest.TestCase):
    def test_rdap_do_registro_br(self):
        r = registro.coletar(montar(fontes={"https://rdap.registro.br/domain/": RDAP_BR}))
        self.assertEqual((r.criado, r.expira), ("2009-05-28", "2027-05-28"))
        self.assertEqual((r.titular_tipo, r.titular_cnpj), ("cnpj", CNPJ_A))
        self.assertEqual((r.titular_nome, r.delegacao_assinada), ("EMPRESA", True))

    def test_outros_tlds_usam_a_lista_da_iana(self):
        fontes = {
            registro.BOOTSTRAP: {"services": [[["app", "dev"], ["https://rdap.x.example/v1"]]]},
            "https://rdap.x.example/v1/domain/empresa.dev": RDAP_BR,
        }
        self.assertEqual(registro.coletar(montar("empresa.dev", fontes=fontes)).origem, "RDAP")

    def test_whois_quando_o_rdap_falha(self):
        whois = {
            "whois.iana.org": "whois:        whois.registro.br\n",
            "whois.registro.br": WHOIS_BR_CPF,
        }
        r = registro.coletar(montar(whois=whois))
        self.assertEqual((r.origem, r.criado, r.expira), ("WHOIS", "2009-05-28", "2027-05-28"))
        self.assertEqual((r.titular_tipo, r.titular_nome), ("cpf", "M. da S."))
        self.assertIsNone(r.titular_cnpj)

    def test_whois_de_gtld_usa_os_mesmos_nomes_do_rdap(self):
        r = registro.interpretar_whois(WHOIS_GTLD.replace("\n", "\r\n"))
        self.assertEqual((r.criado, r.registrador), ("2009-05-28", "Registrador Ltda."))
        self.assertEqual(r.situacoes, ["client transfer prohibited"])

    def test_dominio_inexistente_nao_e_falha_de_rede(self):
        fontes = {"https://rdap.registro.br/": NaoEncontrado("404")}
        with self.assertRaises(NaoEncontrado):
            registro.coletar(montar(fontes=fontes))

    def test_pessoa_fisica_so_aparece_a_pedido(self):
        dados = {**RDAP_BR, "entities": [{**RDAP_BR["entities"][0]}]}
        dados["entities"][0]["publicIds"] = [{"type": "cpf", "identifier": "***.1-**"}]
        dados["entities"][0]["vcardArray"] = ["vcard", [["fn", {}, "text", "Maria da Silva"]]]
        self.assertEqual(registro.interpretar_rdap(dados).titular_nome, "M. da S.")
        self.assertEqual(registro.interpretar_rdap(dados, True).titular_nome, "Maria da Silva")


RECEITA = {
    "razao_social": "EMPRESA LTDA",
    "descricao_situacao_cadastral": "ATIVA",
    "data_inicio_atividade": "2010-03-04",
    "capital_social": 50000,
    "identificador_matriz_filial": 1,
    "opcao_pelo_mei": None,
    "email": None,  # os espelhos apagam este campo antes de publicar
    "qsa": [
        {"nome_socio": "MARIA DA SILVA", "identificador_de_socio": 2},
        {"nome_socio": "HOLDING SA", "identificador_de_socio": 1},
    ],
}


class Empresa(unittest.TestCase):
    def test_interpreta_o_cadastro(self):
        e = empresa.coletar(montar(fontes={"https://brasilapi.com.br/": RECEITA}), CNPJ_A)
        self.assertEqual((e.situacao, e.abertura, e.capital), ("ATIVA", "2010-03-04", 50000.0))
        self.assertEqual([s.nome for s in e.socios], ["M. da S.", "HOLDING SA"])
        self.assertEqual((e.mei, e.matriz), (False, True))

    def test_codigo_da_natureza_juridica(self):
        for bruto, esperado in ((3999, 3999), ("2062", 2062), (0, None), ("x", None), (None, None)):
            with self.subTest(bruto):
                e = empresa.interpretar({**RECEITA, "codigo_natureza_juridica": bruto}, CNPJ_A)
                self.assertEqual(e.natureza_codigo, esperado)

    def test_usa_o_segundo_espelho(self):
        fontes = {
            "https://brasilapi.com.br/": ErroFonte("HTTP 503"),
            "https://minhareceita.org/": RECEITA,
        }
        self.assertEqual(empresa.coletar(montar(fontes=fontes), CNPJ_A).capital, 50000.0)

    def test_so_diz_que_nao_existe_se_os_dois_disserem(self):
        ausente = NaoEncontrado("404")
        dois = {"https://brasilapi.com.br/": ausente, "https://minhareceita.org/": ausente}
        with self.assertRaises(NaoEncontrado):
            empresa.coletar(montar(fontes=dois), CNPJ_A)
        um = {"https://brasilapi.com.br/": ausente, "https://minhareceita.org/": ErroFonte("fora")}
        with self.assertRaises(ErroFonte) as contexto:
            empresa.coletar(montar(fontes=um), CNPJ_A)
        self.assertNotIsInstance(contexto.exception, NaoEncontrado)

    def test_sancao_de_outra_empresa_e_descartada(self):
        def registro_ceis(numero):
            return {
                "dataInicioSancao": "25/06/2024",
                "dataFimSancao": "Sem informação",
                "tipoSancao": {"descricaoResumida": "Inidoneidade"},
                "orgaoSancionador": {"nome": "Ministério"},
                "sancionado": {"codigoFormatado": numero},
            }

        # A API devolve a lista geral quando ignora o filtro.
        geral = [registro_ceis("00.000.000/0001-91"), registro_ceis("12.ABC.345/01DE-35"), {}]
        meios = montar(fontes={"https://api.portaldatransparencia.gov.br/": geral})
        meios.token_transparencia = "chave"
        sancoes, origem = empresa.coletar_sancoes(meios, CNPJ_A)
        self.assertEqual(origem, "Portal da Transparência")
        self.assertEqual([s.cadastro for s in sancoes], ["CEIS", "CNEP"])
        self.assertEqual((sancoes[0].inicio, sancoes[0].fim), ("2024-06-25", None))
        self.assertEqual(meios.fontes.pedidos[0][1]["cabecalhos"]["chave-api-dados"], "chave")

    def test_sem_chave_usa_a_copia_das_sancoes(self):
        multa = {
            "categoria": "Multa - Lei da Empresa Limpa",
            "orgao_sancionador": "Prefeitura",
            "data_inicio": "25/06/2024",
            "data_final": "",
        }
        copia = {"ceis": None, "cnep": {"updated_at": "x", "sancoes": [multa]}}
        meios = montar(fontes={f"{OPENCNPJ}?datasets=ceis,cnep": copia})
        sancoes, origem = empresa.coletar_sancoes(meios, CNPJ_A)
        self.assertEqual(origem, "cópia mensal do OpenCNPJ")
        self.assertEqual(
            sancoes,
            [Sancao("CNEP", "Multa - Lei da Empresa Limpa", "Prefeitura", "2024-06-25", None)],
        )

    def test_chave_recusada_cai_para_a_copia_e_avisa(self):
        fontes = {
            "https://api.portaldatransparencia.gov.br/": ErroFonte("HTTP 401"),
            OPENCNPJ: {"ceis": None, "cnep": None},
        }
        meios = montar(fontes=fontes)
        meios.token_transparencia = "vencida"
        sancoes, origem = empresa.coletar_sancoes(meios, CNPJ_A)
        self.assertEqual(sancoes, [])
        self.assertIn("chave recusada", origem)

    def test_lista_de_sancoes_ausente_nao_e_ficha_limpa(self):
        for resposta in ({}, {"ceis": None}, [], {"error": "invalid dataset: cnep"}):
            with self.subTest(str(resposta)), self.assertRaises(ErroFonte):
                empresa.coletar_sancoes(montar(fontes={OPENCNPJ: resposta}), CNPJ_A)


OPENCNPJ = f"https://api.opencnpj.org/{CNPJ_A}"
WAYBACK = {
    "https://web.archive.org/cdx": [["timestamp", "original"], ["20250102030405", "http://x/"]],
    "https://web.archive.org/web/": b"CNPJ 12.ABC.345/01DE-35",
}


def titular(numero):
    registrante = {**RDAP_BR["entities"][0]}
    registrante["publicIds"] = [{"type": "cnpj", "identifier": cnpj.formatar(numero)}]
    return {**RDAP_BR, "entities": [registrante]}


class Procura(unittest.TestCase):
    """Um palpite aceito sem prova colocaria o site de outra empresa no dossiê."""

    def procurar(self, email=None, titulares=None, fontes=None, numero=CNPJ_A, **cadastro):
        """`titulares` diz quem registrou cada domínio; só os que estão ali existem."""
        titulares = titulares or {}
        self.meios = montar(
            "",
            fontes={
                **{f"{REGISTRO}{nome}": titular(n) for nome, n in titulares.items()},
                REGISTRO: NaoEncontrado("404"),
                "https://api.opencnpj.org/": {"email": email},
                "https://web.archive.org/cdx": [["timestamp", "original"]],
                **(fontes or {}),
            },
            zona={(nome, "NS"): ["a.x"] for nome in titulares},
        )
        dados = {**RECEITA, "razao_social": "", **cadastro}
        return procura.coletar(self.meios, numero, empresa.interpretar(dados, numero))

    def pedidos(self, comeco):
        return [url for url, _ in self.meios.fontes.pedidos if url.startswith(comeco)]

    def test_dominio_do_email_registrado_no_cnpj(self):
        achado = self.procurar("NF@Mail.EMPRESA.com.br ", {D: CNPJ_A})
        self.assertEqual(achado, (D, "registrado no CNPJ da empresa"))

    def test_filial_vale_como_a_mesma_empresa(self):
        filial = CNPJ_A[:8] + "0002"
        filial += cnpj.digitos_verificadores(filial)
        self.assertEqual(self.procurar(f"a@{D}", {D: CNPJ_A}, numero=filial)[0], D)

    def test_dominio_do_contador_e_recusado(self):
        with self.assertRaises(NaoEncontrado) as contexto:
            self.procurar("fiscal@contador.com.br", {"contador.com.br": CNPJ_B})
        self.assertIn("usa contador.com.br, sem prova", str(contexto.exception))

    def test_dominio_declarado_vale_se_a_pagina_mostra_o_cnpj(self):
        achado = self.procurar("oi@empresa.com", fontes=WAYBACK)
        self.assertEqual(achado[0], "empresa.com")
        self.assertIn("a página mostra o CNPJ", achado[1])
        self.assertEqual(self.pedidos("https://rdap.verisign.com/"), [])

    def test_nome_parecido_so_vale_com_o_registro_br(self):
        nome = {"razao_social": "EMPRESA LTDA"}
        for email in ("empresa@gmail.com", None, "NAO TEM", ""):
            with self.subTest(email):
                self.assertEqual(self.procurar(email, {D: CNPJ_A}, **nome)[0], D)
        # Um site falso copia o nome e o CNPJ de propósito.
        with self.assertRaises(NaoEncontrado):
            self.procurar(None, {D: CNPJ_B}, WAYBACK, **nome)
        self.assertEqual(self.pedidos("https://web.archive.org/"), [])
        # O mesmo domínio no e-mail e no nome só é consultado uma vez.
        with self.assertRaises(NaoEncontrado):
            self.procurar(f"a@{D}", {D: CNPJ_B}, **nome)
        self.assertEqual(len(self.pedidos(REGISTRO)), 1)

    def test_falha_nao_vira_nao_existe(self):
        fora = {"https://api.opencnpj.org/": ErroFonte("HTTP 503")}
        nome = {"razao_social": "EMPRESA LTDA"}
        self.assertEqual(self.procurar(None, {D: CNPJ_A}, fora, **nome)[0], D)
        with self.assertRaises(ErroFonte) as contexto:
            self.procurar(None, {}, fora, **nome)
        self.assertNotIsInstance(contexto.exception, NaoEncontrado)

    def test_respeita_o_limite_do_registro_br(self):
        nome = "ABC DEF GHI JKL MNO PQR STU VWX"
        alheios = dict.fromkeys(procura.palpites(cadastro(nome_fantasia=nome)), CNPJ_B)
        self.assertGreater(len(alheios), procura.MAX_TITULARES)
        with self.assertRaises(NaoEncontrado):
            self.procurar(None, alheios, nome_fantasia=nome)
        self.assertEqual(len(self.pedidos(REGISTRO)), procura.MAX_TITULARES)
        # Se ele recusa a primeira, as outras não são feitas.
        recusa = {f"{REGISTRO}{alheio}": ErroFonte("HTTP 429") for alheio in alheios}
        with self.assertRaises(ErroFonte):
            self.procurar(None, alheios, recusa, nome_fantasia=nome)
        self.assertEqual(len(self.pedidos(REGISTRO)), 1)

    def test_palpites(self):
        casos = [
            (
                {"razao_social": "PÃO D'ÁVILA & CIA. LTDA - ME"},
                ["paodavilacia", "paodavila", "pao"],
            ),
            ({"nome_fantasia": "CASA DO PÃO"}, ["casadopao", "casapao", "casa"]),
            ({"nome_fantasia": "XY Z", "razao_social": "99 S. A. EM LIQUIDACAO"}, ["xyz", "xy"]),
            ({"nome_fantasia": "X"}, []),
            ({"razao_social": "JOAO DA SILVA", "codigo_natureza_juridica": 2135}, []),
            ({"razao_social": "JOAO DA SILVA", "opcao_pelo_mei": True}, []),
            ({"razao_social": "NOME COMPRIDO DEMAIS PARA O REGISTRO"}, None),
        ]
        for dados, rotulos in casos:
            with self.subTest(dados):
                achados = procura.palpites(cadastro(**dados))
                if rotulos is None:
                    self.assertTrue(all(len(a.split(".")[0]) <= 26 for a in achados))
                    self.assertEqual(achados[0], "nomecompridodemaisregistro.com.br")
                else:
                    self.assertEqual(achados, [f"{r}.com.br" for r in rotulos])
        associacao = cadastro(nome_fantasia="AURORA", codigo_natureza_juridica=3999)
        self.assertEqual(procura.palpites(associacao), ["aurora.org.br", "aurora.com.br"])


REGISTRO = "https://rdap.registro.br/domain/"


def cadastro(**dados):
    return empresa.interpretar({**RECEITA, "razao_social": "", **dados}, CNPJ_A)


class SPF(unittest.TestCase):
    def avaliar(self, *registros, **outros):
        zona = {(D, "TXT"): list(registros)}
        zona.update({(nome.replace("__", "."), "TXT"): valor for nome, valor in outros.items()})
        return correio.coletar_spf(montar(zona=zona).dns, D)

    def test_conta_consultas_dentro_dos_include(self):
        spf = self.avaliar(
            "v=spf1 a mx include:um.x ip4:192.0.2.0/24 ~all",
            **{"um__x": ["v=spf1 include:dois.x exists:y -all"], "dois__x": ["v=spf1 a -all"]},
        )
        self.assertEqual((spf.consultas, spf.politica, spf.erros), (6, "~", []))
        self.assertEqual((spf.redes, spf.inclui), (["192.0.2.0/24"], ["um.x"]))

    def test_acha_a_politica(self):
        casos = {"-all": "-", "?all": "?", "+all": "+", "all": "+", "a": None}
        for fim, esperado in casos.items():
            with self.subTest(fim):
                self.assertEqual(self.avaliar(f"v=spf1 {fim}").politica, esperado)

    def test_segue_redirect_so_sem_all(self):
        outro = {"outro__x": ["v=spf1 -all"]}
        self.assertEqual(self.avaliar("v=spf1 redirect=outro.x", **outro).politica, "-")
        self.assertEqual(self.avaliar("v=spf1 redirect=outro.x ?all", **outro).politica, "?")

    def test_aponta_erros(self):
        casos = {
            "mais de um": (["v=spf1 -all", "v=spf1 ~all"], "2 registros"),
            "sem destino": (["v=spf1 include:nada.x -all"], "não publica SPF"),
            "circular": ([f"v=spf1 include:{D} -all"], "circular"),
            "rede errada": (["v=spf1 ip4:999.1.1.1 -all"], "endereço inválido"),
            "limite": (["v=spf1 " + "a " * 11 + "-all"], "11 consultas"),
        }
        for nome, (registros, motivo) in casos.items():
            with self.subTest(nome):
                self.assertIn(motivo, " ".join(self.avaliar(*registros).erros))

    def test_include_que_nao_responde_nao_vira_erro_do_fornecedor(self):
        spf = self.avaliar("v=spf1 include:fora.x -all", **{"fora__x": None})
        self.assertEqual((spf.erros, spf.completo), ([], False))

    def test_ignora_txt_parecido(self):
        self.assertEqual(self.avaliar("v=spf10 -all", "outro").registros, [])

    def test_include_malicioso_termina(self):
        # Cada registro inclui dois novos: sem limite, seriam bilhões de consultas.
        class Infinito(type(montar().dns)):
            chamadas = 0

            def consultar(self, nome, tipo):
                type(self).chamadas += 1
                texto = f"v=spf1 include:a.{nome} include:b.{nome} -all"
                return RespostaDNS(0, False, [Registro(nome, tipo, texto)])

        spf = correio.coletar_spf(Infinito(), D)
        self.assertIn("consultas DNS", " ".join(spf.erros))
        self.assertLess(Infinito.chamadas, 100)


class DMARC(unittest.TestCase):
    def avaliar(self, *registros, dominio=D, em=D):
        return correio.coletar_dmarc(montar(zona={(f"_dmarc.{em}", "TXT"): registros}).dns, dominio)

    def test_politicas(self):
        casos = {
            "v=DMARC1; p=reject": ("reject", "reject"),
            "v=DMARC1;p=quarantine;sp=none": ("quarantine", "none"),
            "v=DMARC1; p=reject; t=y": ("quarantine", "reject"),
            "v=DMARC1; p=quarantine; t=y": ("none", "quarantine"),
            "v=DMARC1; p=qualquer": ("none", "none"),
            "v=DMARC1": ("none", "none"),
        }
        for registro_dmarc, esperado in casos.items():
            with self.subTest(registro_dmarc):
                d = self.avaliar(registro_dmarc)
                self.assertEqual((d.efetiva, d.subdominios), esperado)

    def test_herda_de_dominio_acima(self):
        d = self.avaliar("v=DMARC1; p=reject; sp=quarantine", em="com.br")
        self.assertEqual((d.encontrado_em, d.efetiva), ("com.br", "quarantine"))

    def test_registro_repetido_ou_malformado_nao_vale(self):
        repetido = self.avaliar("v=DMARC1; p=reject", "v=DMARC1; p=none")
        self.assertEqual((repetido.registro, repetido.repetido), (None, True))
        self.assertIsNone(self.avaliar("p=reject; v=DMARC1").registro)
        self.assertIsNone(self.avaliar("v=DMARC10; p=reject").registro)

    def test_detalhes(self):
        d = self.avaliar("v=DMARC1; p=reject; pct=25; rua=mailto:a@b.c")
        self.assertEqual((d.pct, d.relatorios), (25, True))


class DKIM(unittest.TestCase):
    CHAVE_1024 = (
        "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDl0EpqWEraffdR45Xg/30dBoOXTzKilY9nDIRMxBSFn7OQuuig"
        "d/0L11rxqPepsw2v8c0AiGDeDtGKwgzNyQWR7PV5me58NsvBLCXdgn9wFuZCMmuzXLx6AX0ENRxb/izeWpuqFMPd"
        "t9kMJweccmo2wmh8Tze9uxKm0k4nekjn8wIDAQAB"
    )

    def test_mede_a_chave_rsa(self):
        chave = correio.ler_dkim("s1", f"v=DKIM1; k=rsa; p={self.CHAVE_1024}")
        self.assertEqual((chave.algoritmo, chave.bits), ("rsa", 1024))

    def test_ed25519(self):
        self.assertEqual(correio.ler_dkim("s", "k=ed25519; p=" + "A" * 43 + "=").bits, 256)

    def test_ignora_chave_revogada_ou_corrompida(self):
        for registro_dkim in ("v=DKIM1; p=", "v=DKIM1; p=####", "v=DKIM1; p=MIGf", "outra coisa"):
            with self.subTest(registro_dkim):
                self.assertIsNone(correio.ler_dkim("s", registro_dkim))


class EmailCompleto(unittest.TestCase):
    def test_falha_no_dmarc_nao_apaga_o_spf(self):
        zona = {(D, "TXT"): ["v=spf1 -all"], (f"_dmarc.{D}", "TXT"): None}
        email = correio.coletar(montar(zona=zona))
        self.assertEqual(email.spf.politica, "-")
        self.assertIsNone(email.dmarc)

    def test_falha_total_e_erro(self):
        zona = {(D, "TXT"): None, (f"_dmarc.{D}", "TXT"): None}
        with self.assertRaises(ErroDNS):
            correio.coletar(montar(zona=zona))


class Infra(unittest.TestCase):
    def test_dns(self):
        zona = {
            (D, "NS"): ["b.dns.br", "a.dns.br"],
            (D, "MX"): [(20, "mx2.x"), (10, "mx1.x")],
            (f"www.{D}", "A"): ["192.0.2.1"],
            (D, "CAA"): None,
        }
        fatos = infra.coletar_dns(montar(zona=zona))
        self.assertEqual((fatos.ns, fatos.mx), (["a.dns.br", "b.dns.br"], ["mx1.x", "mx2.x"]))
        self.assertEqual(fatos.ipv4, ["192.0.2.1"])  # só o www responde
        self.assertIsNone(fatos.caa)

    def test_mx_nulo(self):
        fatos = infra.coletar_dns(montar(zona={(D, "NS"): ["a.x"], (D, "MX"): [(0, "")]}))
        self.assertEqual((fatos.mx, fatos.mx_nulo), ([], True))

    def test_dominio_fora_do_dns(self):
        self.assertFalse(infra.coletar_dns(montar(zona={})).existe)

    def test_dono_do_ip(self):
        zona = {
            ("1.2.0.192.origin.asn.cymru.com", "TXT"): [
                "64500 64501 | 192.0.2.0/24 | BR | lacnic | x"
            ],
            ("AS64500.asn.cymru.com", "TXT"): ["64500 | US | arin | 2010 | CLOUDFLARENET - X, US"],
        }
        zona = {(nome.lower(), tipo): v for (nome, tipo), v in zona.items()}
        ips = infra.coletar_ips(montar(zona=zona), ["192.0.2.1", "192.0.2.77", "10.0.0.1"])
        self.assertEqual([i.asn for i in ips], [64500, 64500, None])
        self.assertEqual((ips[0].cdn, ips[0].rede), ("Cloudflare", "CLOUDFLARENET - X"))

    def test_quartas_partes(self):
        textos = [
            "google-site-verification=abc",
            "MS=ms123",
            "atlassian-domain-verification=x",
            "ms",
        ]
        achadas = infra.quartas_partes(
            montar(zona={(D, "TXT"): textos}), ["sendgrid.net", "_spf.google.com"], "Microsoft 365"
        )
        self.assertEqual(achadas, ["Atlassian", "Google", "Microsoft 365", "Twilio SendGrid"])


class Superficie(unittest.TestCase):
    def test_junta_filtra_e_classifica(self):
        crt = [
            {"name_value": f"*.{D}\n{D}\nwww.{D}", "not_before": "2015-02-03T00:00:00"},
            {"name_value": f"API-HML.{D}\nvpn.{D}\ngrafana.{D}", "not_before": "2020-01-01"},
            {"name_value": f"outra.com\nx@{D}\nfalsa{D}", "not_before": None},
        ]
        zona = {
            (f"www.{D}", "A"): ["192.0.2.1"],
            (f"api-hml.{D}", "A"): ["192.0.2.2"],
            (f"vpn.{D}", "A"): ["10.1.1.1"],
            (f"loja.{D}", "A"): RespostaDNS(3, False, [Registro("loja", "CNAME", "x.sumiu.app")]),
        }
        fontes = {
            "https://crt.sh/": crt,
            "https://api.certspotter.com/": [{"dns_names": [f"loja.{D}"]}],
        }
        s, avisos = superficie.coletar(montar(zona=zona, fontes=fontes))
        self.assertEqual((s.total, s.primeiro_certificado, avisos), (5, "2015-02-03", []))
        ativos = {x.nome.split(".")[0]: x for x in s.ativos}
        self.assertEqual(set(ativos), {"www", "api-hml", "vpn", "loja"})
        self.assertEqual(ativos["api-hml"].papel, "teste")
        self.assertEqual((ativos["vpn"].papel, ativos["vpn"].interno), ("administracao", True))
        self.assertTrue(ativos["loja"].orfao)

    def test_apelido_so_e_orfao_se_o_destino_nao_existe(self):
        apelido = Registro("x", "CNAME", "x.servico.app")
        zona = {
            (f"vivo.{D}", "A"): RespostaDNS(0, False, [apelido, Registro("x", "A", "192.0.2.1")]),
            (f"sem-ip.{D}", "A"): RespostaDNS(0, False, [apelido]),
            (f"proprio.{D}", "A"): RespostaDNS(3, False, [Registro("x", "CNAME", f"y.{D}")]),
        }
        nomes = "\n".join(nome for nome, _ in zona)
        fontes = {"https://crt.sh/": [{"name_value": nomes}]}
        s, _ = superficie.coletar(montar(zona=zona, fontes=fontes))
        self.assertEqual([(x.nome, x.orfao) for x in s.ativos], [(f"vivo.{D}", False)])

    def test_uma_fonte_basta_e_a_outra_vira_aviso(self):
        fontes = {"https://api.certspotter.com/": [{"dns_names": [f"a.{D}"]}]}
        s, avisos = superficie.coletar(montar(fontes=fontes))
        self.assertEqual((s.total, s.fontes, len(avisos)), (1, ["Cert Spotter"], 1))

    def test_terceira_fonte_e_so_reserva(self):
        fontes = {"https://api.hackertarget.com/": f"a.{D},192.0.2.1\n".encode()}
        s, _ = superficie.coletar(montar(fontes=fontes))
        self.assertEqual((s.fontes, s.parcial), (["HackerTarget"], True))
        with self.assertRaises(ErroFonte):
            superficie.coletar(
                montar(fontes={"https://api.hackertarget.com/": b"API count exceeded"})
            )

    def test_limite_de_nomes_prioriza_os_sensiveis(self):
        nomes = [f"cliente{i}.{D}" for i in range(superficie.MAX_RESOLVIDOS)] + [f"homolog.{D}"]
        meios = montar(
            fontes={"https://crt.sh/": [{"name_value": "\n".join(nomes)}]},
            zona={(f"homolog.{D}", "A"): ["192.0.2.1"]},
        )
        s, _ = superficie.coletar(meios)
        self.assertEqual((s.total, s.analisados), (len(nomes), superficie.MAX_RESOLVIDOS))
        self.assertTrue(s.parcial)
        self.assertEqual([x.nome for x in s.ativos], [f"homolog.{D}"])

    def test_funcao_sugerida_pelo_nome(self):
        casos = {
            "api-hml2": ("teste", f"api-hml2.{D}"),
            "painel.api.homologacao.sis": ("teste", f"homologacao.sis.{D}"),
            "adm": ("administracao", f"adm.{D}"),
            "detalhe": (None, ""),
            "contestacao": (None, ""),
            "developers": (None, ""),
            "gitano": (None, ""),
        }
        for nome, esperado in casos.items():
            with self.subTest(nome):
                self.assertEqual(classificar(f"{nome}.{D}", D), esperado)

    def ativos(self, zona, *nomes):
        """Registros encontrados e os nomes que cada curinga cobre, sem o domínio no fim."""
        lista = "\n".join(f"{n}.{D}" for n in nomes)
        zona = {(f"{n}.{D}", tipo): v for (n, tipo), v in zona.items()}
        s, _ = superficie.coletar(
            montar(zona=zona, fontes={"https://crt.sh/": [{"name_value": lista}]})
        )
        curto = len(D) + 1
        return {x.nome[:-curto]: sorted(n[:-curto] for n in x.cobre) for x in s.ativos}

    def test_nome_que_so_responde_por_curinga_nao_conta_como_ativo(self):
        zona = {
            ("www", "A"): ["192.0.2.1"],
            ("*.hml.sis", "A"): ["192.0.2.9"],
            ("api.hml.sis", "A"): ["192.0.2.5"],
        }
        self.assertEqual(
            self.ativos(zona, "www", "a.hml.sis", "x.y.hml.sis", "api.hml.sis", "b.api.hml.sis"),
            {"www": [], "api.hml.sis": [], "*.hml.sis": ["a.hml.sis", "x.y.hml.sis"]},
        )

    def test_curinga_no_topo_do_dominio(self):
        zona = {
            ("*", "A"): ["192.0.2.9", "192.0.2.8"],
            ("mail", "A"): ["192.0.2.1"],
            ("parte", "A"): ["192.0.2.8"],  # servidores podem devolver só parte da lista
            # "sis" existe, então o curinga do topo não vale abaixo dele: este é registro próprio.
            ("app.sis", "A"): ["192.0.2.9"],
        }
        self.assertEqual(
            self.ativos(zona, "mail", "velho", "outro.velho", "parte", "app.sis"),
            {"mail": [], "app.sis": [], "*": ["outro.velho", "parte", "velho"]},
        )

    def test_nome_so_com_ipv6_conta_como_ativo(self):
        self.assertEqual(self.ativos({("v6", "AAAA"): ["2001:db8::1"]}, "v6"), {"v6": []})

    def test_curinga_por_apelido(self):
        def cadeia(ip, *apelidos):
            registros = [Registro("x", "CNAME", a) for a in apelidos]
            return RespostaDNS(0, False, [*registros, Registro("x", "A", ip)])

        zona = {
            ("*", "A"): cadeia("192.0.2.9", "loja.cdn.net", "pop1.cdn.net"),
            # Mesmo primeiro salto, com fim de cadeia diferente: é o mesmo registro.
            ("a", "A"): cadeia("192.0.2.8", "loja.cdn.net", "pop2.cdn.net"),
            # Fim de cadeia igual, mas o registro é outro.
            ("b", "A"): cadeia("192.0.2.9", "b.cdn.net", "pop1.cdn.net"),
            ("c", "A"): ["192.0.2.9"],
        }
        self.assertEqual(self.ativos(zona, "a", "b", "c"), {"*": ["a"], "b": [], "c": []})

    def test_curinga_orfao_e_um_achado_so(self):
        sumiu = RespostaDNS(3, False, [Registro("x", "CNAME", "x.sumiu.app")])
        s, _ = superficie.coletar(
            montar(
                zona={(f"*.{D}", "A"): sumiu},
                fontes={"https://crt.sh/": [{"name_value": f"a.{D}\nb.{D}"}]},
            )
        )
        self.assertEqual([(x.nome, x.orfao, len(x.cobre)) for x in s.ativos], [(f"*.{D}", True, 2)])

    def test_sem_o_crtsh_segue_as_paginas_do_cert_spotter(self):
        url = (
            f"https://api.certspotter.com/v1/issuances?domain={D}"
            "&include_subdomains=true&expand=dns_names"
        )
        paginas = {
            f"{url}&after=2": [],
            f"{url}&after=1": [{"id": "2", "dns_names": [f"b.{D}"]}],
            url: [{"id": "1", "dns_names": [f"a.{D}"]}],
        }
        crt = "https://crt.sh/"
        casos = {
            "crt.sh fora do ar": (paginas, 2, True, 3),
            "crt.sh vazio": ({crt: [], **paginas}, 2, True, 3),
            "crt.sh com lixo": ({crt: ["lixo"], **paginas}, 2, True, 3),
            "crt.sh respondeu": ({crt: [{"name_value": f"c.{D}"}], **paginas}, 2, False, 1),
            "limite na terceira página": (
                {**paginas, f"{url}&after=2": ErroFonte("HTTP 429")},
                2,
                True,
                3,
            ),
            "página que se repete": ({url: paginas[url]}, 1, True, superficie.MAX_PAGINAS),
            "domínio sem certificado": ({crt: [], url: []}, 0, False, 1),
        }
        for nome, (fontes, total, parcial, consultas) in casos.items():
            with self.subTest(nome):
                meios = montar(fontes=fontes)
                s, _ = superficie.coletar(meios)
                self.assertEqual((s.total, s.parcial), (total, parcial))
                self.assertIn("Cert Spotter", s.fontes)
                pedidos = [u for u, _ in meios.fontes.pedidos if u.startswith(url)]
                self.assertEqual(len(pedidos), consultas)

    def test_certificado_curinga_esconde_os_nomes(self):
        for nomes, esperado in ((f"*.{D}\n{D}", True), (f"{D}\n*.a.{D}", False)):
            s, _ = superficie.coletar(montar(fontes={"https://crt.sh/": [{"name_value": nomes}]}))
            self.assertEqual(s.certificado_curinga, esperado)


def visita(url, corpo="", status=200, tls=None, **cabecalhos):
    lista = [(k.replace("_", "-"), v) for k, v in cabecalhos.items()]
    return Visita(Resposta(status, url, corpo.encode(), lista), [url], tls)


class Site(unittest.TestCase):
    PAGINA = (
        "<title>Empresa &amp; Filhos\n</title><script>CNPJ: 11222333000181</script>"
        "<link href='/wp-content/x.css'><p>CNPJ <b>12.ABC.345/01DE-35</b></p>"
    )

    def paginas(self, **extras):
        base = f"https://{D}/"
        tls = InfoTLS("TLSv1.3", "x", "AC", "2027-02-01", 2)
        return {
            base: visita(base, self.PAGINA, tls=tls, Server="nginx", Set_Cookie="s=1; Secure"),
            f"http://{D}/": Visita(Resposta(200, base, b""), [f"http://{D}/", base], None),
            f"{base}.well-known/security.txt": visita(base, "Contact: a@b\nExpires: 2027-01-01"),
            f"{base}wp-json/wp/v2/users?per_page=1": visita(base, "[]", X_WP_Total="4"),
            **extras,
        }

    def test_visita_completa(self):
        w, cnpjs = web.coletar(montar(alvo=AlvoFalso(self.paginas())))
        self.assertEqual(cnpjs, [CNPJ_A])  # o do script não conta: ninguém o vê na página
        self.assertEqual((w.titulo, w.wordpress, w.wp_autores), ("Empresa & Filhos", True, 4))
        self.assertEqual((w.https, w.http_redireciona, w.security_txt), (True, True, "ok"))
        self.assertTrue(w.cookies[0].seguro)
        self.assertFalse(w.cookies[0].http_only)

    def test_tenta_o_www_e_depois_http(self):
        paginas = {f"https://www.{D}/": visita(f"https://www.{D}/", "oi")}
        self.assertTrue(web.coletar(montar(alvo=AlvoFalso(paginas)))[0].https)
        paginas = {f"http://{D}/": visita(f"http://{D}/", "oi")}
        self.assertFalse(web.coletar(montar(alvo=AlvoFalso(paginas)))[0].https)
        with self.assertRaises(ErroFonte):
            web.coletar(montar(alvo=AlvoFalso()))

    def test_so_afirma_que_nao_ha_cnpj_quando_leu_a_pagina(self):
        base = f"https://{D}/"
        longa = "palavra " * 40
        casos = [
            (visita(base, longa), []),
            (visita(base, "<div id=app></div><script>" + longa + "</script>"), None),
            (visita(base, longa, status=403), None),
            (Visita(Resposta(302, base, longa.encode()), [base], None, "em excesso"), None),
        ]
        for i, (pagina, esperado) in enumerate(casos):
            with self.subTest(i):
                meios = montar(alvo=AlvoFalso({base: pagina}))
                self.assertEqual(web.coletar(meios)[1], esperado)

    def test_porta_80_fechada_conta_como_protegida(self):
        extras = {f"http://{D}/": PortaFechada("conexão recusada")}
        w, _ = web.coletar(montar(alvo=AlvoFalso(self.paginas(**extras))))
        self.assertTrue(w.http_redireciona)

    def test_security_txt(self):
        casos = {
            "Contact: a@b\nExpires: 2020-01-01T00:00:00Z": "expirado",
            "Contact: a@b": "ok",
            "Expires: 2030-01-01": "sem contato",
            "<!DOCTYPE html><p>Contact: a@b": "ausente",
        }
        for texto, esperado in casos.items():
            with self.subTest(texto):
                resposta = Resposta(200, "", texto.encode())
                self.assertEqual(web.avaliar_security_txt(resposta, montar()), esperado)

    def test_wayback(self):
        cdx = [["timestamp", "original"], ["20120304050607", f"http://{D}/"]]
        meios = montar(fontes={web._CDX: cdx, "https://web.archive.org/web/": self.PAGINA.encode()})
        historico, captura = web.coletar_historico(meios)
        self.assertEqual(historico.primeira_captura, "2012-03-04")
        self.assertEqual(web.cnpjs_arquivados(meios, captura), [CNPJ_A])
        self.assertIn("/web/20120304050607id_/http://empresa.com.br/", meios.fontes.pedidos[-1][0])
        self.assertEqual(web.coletar_historico(montar(fontes={web._CDX: []}))[1], None)


class GitHub(unittest.TestCase):
    def test_conta(self):
        meios = montar(
            fontes={
                "https://api.github.com/users/x/repos": [
                    {"fork": False, "pushed_at": "2026-01-01T00:00:00Z"},
                    {"fork": True, "pushed_at": "2026-05-01T00:00:00Z"},
                ],
                "https://api.github.com/users/x": {
                    "login": "x",
                    "type": "User",
                    "created_at": "2020-01-01T00:00:00Z",
                    "public_repos": 2,
                },
            }
        )
        meios.usuario_github = "x"
        conta = github.coletar(meios)
        self.assertEqual((conta.proprios, conta.ultimo_envio), (1, "2026-01-01"))

    def test_usuario(self):
        self.assertTrue(github.usuario_valido("codigosfilosoficos"))
        for errado in ("../x", "-a", "a b", "a" * 40, "x?y"):
            self.assertFalse(github.usuario_valido(errado))


class CNPJDeApoio(unittest.TestCase):
    def test_constantes(self):
        from b2brecon import cnpj

        self.assertTrue(cnpj.valido(CNPJ_A) and cnpj.valido(CNPJ_B))
