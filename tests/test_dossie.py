"""Do começo ao fim: motor, comparação, relatórios e linha de comando."""

import contextlib
import io
import json
import os
import re
import stat
import tempfile
import unittest
from dataclasses import replace
from html.parser import HTMLParser
from pathlib import Path
from unittest import mock

from b2brecon import cli, demo
from b2brecon.comparacao import ComparacaoInvalida, comparar
from b2brecon.modelo import Situacao, Subdominio, Superficie
from b2brecon.motor import investigar
from b2brecon.rede import ErroFonte, NaoEncontrado
from b2brecon.regras import CATALOGO
from b2brecon.relatorio import catalogo, dados, identidade, markdown, pagina, ressalva, terminal
from tests.apoio import AGORA, CNPJ_A, CNPJ_B, AlvoFalso, montar
from tests.test_coleta import OPENCNPJ, RDAP_BR, RECEITA, visita

RAIZ = Path(__file__).resolve().parent.parent
D = "empresa.com.br"


class _TudoFalha(dict):
    """Zona em que toda consulta DNS falha."""

    def get(self, *_):
        return None


SEM_REDE = _TudoFalha(x=1)


def rodar(*argumentos):
    """Executa a linha de comando e devolve código, saída e erros."""
    saida, erros = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(saida), contextlib.redirect_stderr(erros):
        try:
            codigo = cli.main(list(argumentos))
        except SystemExit as fim:
            codigo = fim.code
    return codigo, saida.getvalue(), erros.getvalue()


def so_cnpj(**opcoes):
    meios = montar("", cnpj=CNPJ_A, **opcoes)
    meios.contexto.alvo = "12.ABC.345/01DE-35"
    return meios


def demonstracao():
    opcoes = cli.criar_analisador().parse_args(["--demo"])
    return investigar(demo.montar(opcoes))


class Motor(unittest.TestCase):
    def test_sem_rede_termina_e_admite_que_nao_sabe(self):
        dossie = investigar(montar(zona=SEM_REDE))
        self.assertEqual(dossie.nivel, "inconclusivo")
        self.assertLess(dossie.cobertura, 20)
        self.assertEqual({f.situacao for f in dossie.fontes}, {"erro", "pulada"})
        self.assertEqual(dossie.linha_do_tempo, [])

    def test_fonte_com_formato_inesperado_nao_derruba_o_resto(self):
        fontes = {
            "https://rdap.registro.br/": {"events": [{"eventDate": 5}, "lixo"]},
            "https://brasilapi.com.br/": RECEITA,
            "https://crt.sh/": ["lixo"],
        }
        dossie = investigar(montar(fontes=fontes, zona={(D, "NS"): ["a.x", "b.x"]}, cnpj=CNPJ_A))
        situacoes = {f.nome: f.situacao for f in dossie.fontes}
        self.assertEqual(situacoes["Registro do domínio"], "erro")
        self.assertEqual(situacoes["Certificados públicos"], "erro")
        self.assertEqual(situacoes["Receita Federal"], "ok")
        # Consulta de sanções que falha não é ficha limpa.
        self.assertEqual(situacoes["Sanções (CEIS e CNEP)"], "erro")
        sancoes = next(v for v in dossie.verificacoes if v.id == "EMP-06")
        self.assertIs(sancoes.situacao, Situacao.INCONCLUSIVA)

    def test_descobre_o_cnpj_pelo_titular_do_dominio(self):
        fontes = {"https://rdap.registro.br/": RDAP_BR, "https://brasilapi.com.br/": RECEITA}
        dossie = investigar(montar(fontes=fontes))
        self.assertEqual(dossie.fatos.empresa.cnpj, CNPJ_A)
        receita = next(f for f in dossie.fontes if f.nome == "Receita Federal")
        self.assertEqual(receita.detalhe, "CNPJ do titular do domínio")

    def test_modo_passivo_nunca_toca_o_alvo(self):
        alvo = AlvoFalso()
        meios = montar(alvo=alvo, fontes={"https://rdap.registro.br/": RDAP_BR})
        dossie = investigar(meios)
        self.assertEqual(alvo.visitas, [])
        for url, _ in meios.fontes.pedidos:
            self.assertNotRegex(url, rf"^https?://([^/]*\.)?{re.escape(D)}(/|$)")
        self.assertFalse(any(f.contato_alvo for f in dossie.fontes))
        self.assertTrue(
            all(v.situacao is Situacao.PULADA for v in dossie.verificacoes if v.id[:3] == "WEB")
        )

    def test_modo_ativo_registra_o_contato(self):
        alvo = AlvoFalso({f"https://{D}/": visita(f"https://{D}/", "<title>x</title>")})
        dossie = investigar(montar(alvo=alvo, ativo=True))
        self.assertEqual([f.nome for f in dossie.fontes if f.contato_alvo], ["Site do alvo"])
        self.assertIsNone(dossie.fatos.cnpjs_no_site)

    def test_modo_passivo_le_o_cnpj_da_copia_arquivada(self):
        fontes = {
            "https://web.archive.org/cdx": [
                ["timestamp", "original"],
                ["20250102030405", "http://x/"],
            ],
            "https://web.archive.org/web/": b"CNPJ 12.ABC.345/01DE-35",
            "https://brasilapi.com.br/": RECEITA,
        }
        dossie = investigar(montar(fontes=fontes))
        self.assertEqual(dossie.fatos.cnpjs_no_site, [CNPJ_A])
        self.assertEqual(dossie.fatos.origem_cnpjs, "cópia de 02/01/2025")
        self.assertEqual(dossie.fatos.empresa.cnpj, CNPJ_A)

    def test_so_com_o_cnpj_acha_o_site_e_investiga_tudo(self):
        fontes = {
            "https://rdap.registro.br/": RDAP_BR,
            "https://brasilapi.com.br/": RECEITA,
            f"{OPENCNPJ}?datasets=receita": {"email": f"nf@{D}"},
            OPENCNPJ: {"ceis": None, "cnep": None},
        }
        meios = so_cnpj(fontes=fontes, zona={(D, "NS"): ["a.x", "b.x"]})
        dossie = investigar(meios)
        self.assertEqual((dossie.contexto.alvo, dossie.contexto.dominio), (D, D))
        busca = next(f for f in dossie.fontes if f.nome == "Busca do site pelo CNPJ")
        self.assertEqual(busca.detalhe, f"{D}, registrado no CNPJ da empresa")
        situacoes = {v.id: v.situacao for v in dossie.verificacoes}
        for regra in ("EMP-01", "EMP-06", "DOM-01", "DOM-05", "DNS-01"):
            self.assertIs(situacoes[regra], Situacao.OK, regra)
        receita = [u for u, _ in meios.fontes.pedidos if u.startswith("https://brasilapi.com.br/")]
        self.assertEqual(len(receita), 1)

    def test_so_com_o_cnpj_e_sem_site_nao_ha_risco_baixo(self):
        fontes = {
            "https://brasilapi.com.br/": RECEITA,
            f"{OPENCNPJ}?datasets=receita": {"email": "empresa@gmail.com"},
            OPENCNPJ: {"ceis": None, "cnep": None},
            "https://api.github.com/": ErroFonte("HTTP 403"),
        }
        meios = so_cnpj(fontes=fontes)
        meios.usuario_github = "empresa"
        dossie = investigar(meios)
        self.assertEqual((dossie.nivel, dossie.contexto.dominio), ("inconclusivo", ""))
        self.assertEqual(dossie.contexto.alvo, "12.ABC.345/01DE-35")
        self.assertEqual(
            {f.nome: f.situacao for f in dossie.fontes},
            {
                "Busca do site pelo CNPJ": "vazia",
                "GitHub": "erro",
                "Receita Federal": "ok",
                "Sanções (CEIS e CNEP)": "ok",
            },
        )
        self.assertTrue(ressalva(dossie).startswith("O site da empresa não foi achado"))
        for formato in (terminal, markdown, pagina):
            texto = formato.renderizar(dossie)
            self.assertIn("12.ABC.345/01DE-35", texto)
            self.assertIn("Falta o site da empresa", texto)
            self.assertRegex(texto, r"\d\d verificações")

    def test_cnpj_que_nao_existe_nao_gera_busca(self):
        ausente = NaoEncontrado("404")
        fontes = {"https://brasilapi.com.br/": ausente, "https://minhareceita.org/": ausente}
        dossie = investigar(so_cnpj(fontes=fontes))
        self.assertNotIn("Busca do site pelo CNPJ", [f.nome for f in dossie.fontes])
        self.assertIn("EMP-01", [v.id for v in dossie.achados])

    def test_subdominio_de_plataforma_nao_culpa_o_fornecedor(self):
        meios = montar("loja.vercel.app", plataforma="vercel.app")
        dossie = investigar(meios)
        self.assertIn("DOM-07", [v.id for v in dossie.achados])
        self.assertFalse(any(v.id.startswith("EML") for v in dossie.achados))


class Comparacao(unittest.TestCase):
    def setUp(self):
        self.atual = demonstracao()
        self.anterior = json.loads(dados.em_json(self.atual))

    def textos(self):
        return [
            f"{m.tipo} {m.regra} {m.texto}" for m in comparar(self.anterior, self.atual).mudancas
        ]

    def verificacao(self, regra):
        return next(v for v in self.anterior["verificacoes"] if v["id"] == regra)

    def test_igual_a_si_mesmo(self):
        self.assertEqual(self.textos(), [])

    def test_aponta_piora_e_melhora(self):
        self.verificacao("EML-03").update(situacao="ok", severidade="info")
        self.verificacao("EMP-01").update(situacao="falha", severidade="critica")
        textos = self.textos()
        self.assertTrue(textos[0].startswith("piorou EML-03"))
        self.assertTrue(textos[1].startswith("melhorou EMP-01"))

    def test_fonte_que_falhou_antes_nao_gera_mudanca(self):
        self.verificacao("EML-03").update(situacao="inconclusiva", severidade="info")
        self.anterior["fatos"]["superficie"] = None
        self.assertEqual(self.textos(), [])

    def test_lista_parcial_nao_gera_mudanca(self):
        superficie = self.anterior["fatos"]["superficie"]
        superficie.update(ativos=[], parcial=True)
        self.verificacao("DNS-06").update(situacao="ok", severidade="info")
        self.assertEqual(self.textos(), [])
        superficie["parcial"] = False
        texto = "\n".join(self.textos())
        self.assertIn("piorou DNS-06", texto)
        self.assertIn("Novos subdomínios ativos", texto)

    def test_fonte_que_falha_agora_nao_gera_mudanca(self):
        self.assertTrue(self.atual.fatos.quartas_partes)
        self.atual.fatos.email, self.atual.fatos.quartas_partes = None, []
        for v in self.atual.verificacoes:
            if v.id.startswith("EML"):
                v.situacao = Situacao.INCONCLUSIVA
        self.assertEqual(self.textos(), [])

    def test_mesmo_cnpj_com_e_sem_site(self):
        # Ontem a busca achou o site; hoje, não. Continua sendo o mesmo fornecedor.
        self.atual.contexto = replace(self.atual.contexto, alvo="12.ABC.345/01DE-35", dominio="")
        self.assertEqual(self.textos(), [])
        self.atual.fatos.cnpj_consultado = CNPJ_B
        with self.assertRaises(ComparacaoInvalida):
            self.textos()

    def test_aponta_mudancas_nos_dados(self):
        fatos = self.anterior["fatos"]
        fatos["superficie"]["ativos"] = fatos["superficie"]["ativos"][1:]
        fatos["dns"]["ns"] = ["ns1.hospedagem.example", "antigo.example"]
        fatos["registro"]["registrador"] = "Outro"
        texto = "\n".join(self.textos())
        self.assertIn("Novos subdomínios ativos: homolog.", texto)
        self.assertIn("Removidos servidores de nomes: antigo.example", texto)
        self.assertIn("Registrador: de Outro para", texto)

    def test_recusa_arquivo_que_nao_serve(self):
        outro = {**self.anterior, "contexto": {"dominio": "outro.com"}}
        for errado in ([], {}, {"verificacoes": []}, {**self.anterior, "esquema": 99}, outro):
            with self.subTest(str(errado)[:40]), self.assertRaises(ComparacaoInvalida):
                comparar(errado, self.atual)
        self.atual.fatos.cnpj_consultado = None
        with self.assertRaises(ComparacaoInvalida):
            comparar({**self.anterior, "contexto": {}, "fatos": {}}, self.atual)


VENENO = (
    "\x1b]0;tomado\x07\x1b[2J</style></script><script>alert(1)</script>"
    "<img src=x onerror=alert(2)>\"'`|*_[link](http://mal.example)@todos www.mal.example\u202e"
)


class _Marcacao(HTMLParser):
    def __init__(self):
        super().__init__()
        self.etiquetas, self.atributos, self.abertas = set(), [], []

    def handle_starttag(self, etiqueta, atributos):
        self.etiquetas.add(etiqueta)
        self.atributos += atributos
        if etiqueta not in ("meta", "br"):
            self.abertas.append(etiqueta)

    def handle_startendtag(self, etiqueta, atributos):
        self.etiquetas.add(etiqueta)

    def handle_endtag(self, etiqueta):
        assert self.abertas.pop() == etiqueta, f"</{etiqueta}> fora de ordem"


class DadosHostis(unittest.TestCase):
    """O alvo controla quase todos os textos. Nenhum relatório pode obedecer a eles."""

    @classmethod
    def setUpClass(cls):
        v = VENENO
        registro = {**RDAP_BR, "status": [v, "client hold"]}
        registro["entities"] = [
            {
                "roles": ["registrant", "registrar"],
                "publicIds": [{"type": "cnpj", "identifier": "12.ABC.345/01DE-35"}],
                "vcardArray": ["vcard", [["fn", {}, "text", v]]],
            }
        ]
        receita = {
            **RECEITA,
            "razao_social": v,
            "nome_fantasia": v,
            "descricao_situacao_cadastral": "BAIXADA",
            "descricao_motivo_situacao_cadastral": v,
            "municipio": v,
            "cnae_fiscal_descricao": v,
            "qsa": [{"nome_socio": v, "qualificacao_socio": v, "identificador_de_socio": 1}],
        }
        site = visita(
            f"https://{D}/",
            f"<title>{v}</title>CNPJ 11.222.333/0001-81",
            Server=f"nginx/1.2 {v}",
            Set_Cookie="PHPSESSID<script>=1",
            Content_Security_Policy=f"script-src * {v}",
        )
        zona = {
            (D, "NS"): [v],
            (D, "MX"): [v],
            (D, "TXT"): [f"v=spf1 ip4:{v} include:{v} ?all"],
            (D, "A"): ["192.0.2.1"],
            (f"_dmarc.{D}", "TXT"): [f"v=DMARC1; p=none; x={v}"],
            ("1.2.0.192.origin.asn.cymru.com", "TXT"): [f"64500 | {v} | {v}"],
            ("as64500.asn.cymru.com", "TXT"): [f"1 | {v} | cloudflare {v}"],
        }
        cls.dossie = investigar(
            montar(
                fontes={
                    "https://rdap.registro.br/": registro,
                    "https://brasilapi.com.br/": receita,
                    "https://crt.sh/": [{"name_value": f"{v}.{D}\nok.{D}"}],
                },
                zona=zona,
                alvo=AlvoFalso({f"https://{D}/": site}),
                ativo=True,
            )
        )
        assert cls.dossie.nivel == "critico"

    def test_json_guarda_texto_ja_limpo(self):
        texto = dados.em_json(self.dossie)
        for proibido in ("\\u001b", "\x1b", "\\u0007", "\u202e"):
            self.assertNotIn(proibido, texto)

    def test_terminal_so_tem_as_cores_da_ferramenta(self):
        texto = terminal.renderizar(self.dossie, cor=True, detalhado=True)
        self.assertNotIn("\x1b", re.sub(r"\x1b\[[\d;]*m", "", texto))
        self.assertNotIn("\x1b", terminal.renderizar(self.dossie, cor=False))

    def test_html_nao_ganha_etiqueta_nem_evento(self):
        texto = pagina.renderizar(self.dossie)
        analise = _Marcacao()
        analise.feed(texto)
        self.assertEqual(analise.abertas, [])
        self.assertFalse(analise.etiquetas & {"script", "img", "iframe", "object", "form", "link"})
        self.assertFalse([a for a, _ in analise.atributos if a.startswith("on")])
        enderecos = {valor for nome, valor in analise.atributos if nome in ("href", "src")}
        self.assertEqual(enderecos, {"https://github.com/codigosfilosoficos/b2b-recon-br"})
        self.assertIn("&lt;script&gt;alert(1)", texto)  # o veneno está lá, mas inerte
        self.assertIn("default-src 'none'", texto)
        self.assertEqual(texto.count("</style>"), 1)

    def test_markdown_nao_cria_link_html_nem_mencao(self):
        texto = markdown.renderizar(self.dossie)
        self.assertNotRegex(texto, r"<(script|img)")
        self.assertNotIn("](http://mal", texto)
        self.assertNotRegex(texto, r"(?<!\\)\]\(http://")
        self.assertNotIn("@todos", texto)
        self.assertNotIn("www.mal", texto)

    def test_ndjson_tem_um_objeto_por_linha(self):
        linhas = dados.em_ndjson(self.dossie).splitlines()
        eventos = [json.loads(linha)["b2brecon"]["evento"] for linha in linhas]
        self.assertEqual(eventos[0], "resumo")
        self.assertEqual(len(eventos), 1 + len(self.dossie.achados))


class Relatorios(unittest.TestCase):
    def test_todos_os_formatos_da_demonstracao(self):
        dossie = demonstracao()
        comparacao = comparar(json.loads(dados.em_json(dossie)), dossie)
        textos = [
            pagina.renderizar(dossie, comparacao),
            markdown.renderizar(dossie, comparacao),
            terminal.renderizar(dossie, comparacao, cor=False),
        ]
        for texto in textos:
            self.assertIn("E-mail do fornecedor pode ser falsificado", texto)
            self.assertIn("12.ABC.345/01DE-35", texto)
            self.assertIn("Nada relevante", texto)
            # Pessoa física aparece só pelas iniciais.
            self.assertNotRegex(texto.lower(), "fulano")

    def campos(self, **fatos):
        dossie = demonstracao()
        for nome, valor in fatos.items():
            setattr(dossie.fatos, nome, valor)
        return dict(identidade(dossie))

    def test_cadastro_de_associacao(self):
        dossie = demonstracao()
        associacao = replace(
            dossie.fatos.empresa,
            capital=0.0,
            natureza_codigo=3999,
            natureza="Associação Privada",
            porte="DEMAIS",
        )
        campos = self.campos(empresa=associacao)
        self.assertEqual(campos["Natureza jurídica"], "Associação Privada")
        self.assertEqual(campos["Capital social"], "não se aplica")
        self.assertEqual(campos["Porte"], "Demais (nem ME nem EPP)")
        self.assertNotIn(
            "Capital social",
            self.campos(empresa=replace(associacao, capital=None, natureza_codigo=2062)),
        )

    def test_resumo_dos_subdominios(self):
        proprio = Subdominio(f"www.{D}", ["192.0.2.1"])
        curinga = Subdominio(f"*.{D}", ["192.0.2.9"], cobre=[f"a.{D}", f"b.{D}"])
        casos = {
            "nenhum nos certificados públicos": {},
            "nenhum nos certificados públicos, que são curinga": {"certificado_curinga": True},
            "1 em certificados e 1 com registro no DNS": {
                "total": 1, "analisados": 1, "ativos": [proprio],
            },
            "9 em certificados, 3 analisados, 1 com registro no DNS e 2 só por curinga "
            "(lista parcial)": {
                "total": 9, "analisados": 3, "ativos": [curinga, proprio], "parcial": True,
            },
        }  # fmt: skip
        for esperado, dados_ in casos.items():
            with self.subTest(esperado):
                campos = self.campos(superficie=Superficie(**dados_))
                self.assertEqual(campos["Subdomínios"], esperado)

    def test_html_lista_o_que_o_curinga_cobre(self):
        dossie = demonstracao()
        nomes = [f"n{i}.hml.{D}" for i in range(6)]
        dossie.fatos.superficie.ativos = [Subdominio(f"*.hml.{D}", ["192.0.2.9"], cobre=nomes)]
        texto = pagina.renderizar(dossie)
        self.assertIn(f"*.hml.{D}<small>responde por n0, n1, n2, n3 e mais 2</small>", texto)

    def test_ressalva_diz_o_que_falta(self):
        dossie = demonstracao()
        self.assertEqual(ressalva(dossie), "")
        dossie.fatos.empresa = None
        self.assertIn("não confirmou o CNPJ", ressalva(dossie))
        dossie.fatos.cnpj_consultado = None
        self.assertIn("--cnpj", ressalva(dossie))
        dossie.cobertura = 59
        self.assertTrue(ressalva(dossie).endswith("Só 59% das verificações tiveram resposta."))
        dossie.fontes[0].situacao = "erro"
        self.assertIn("rode de novo", ressalva(dossie))

    def test_terminal_respeita_a_largura(self):
        texto = terminal.renderizar(demonstracao(), cor=False, largura=70, detalhado=True)
        # Só um nome sem espaço pode passar do limite.
        longas = [linha for linha in texto.splitlines() if len(linha) > 70 and " " in linha.strip()]
        self.assertEqual(longas, [])

    def test_catalogo_publicado_esta_atualizado(self):
        publicado = (RAIZ / "docs" / "REGRAS.md").read_text(encoding="utf-8")
        self.assertEqual(publicado, catalogo.renderizar(CATALOGO))


class LinhaDeComando(unittest.TestCase):
    def setUp(self):
        pasta = tempfile.TemporaryDirectory()
        self.addCleanup(pasta.cleanup)
        self.pasta = Path(pasta.name)

    def test_demonstracao_roda_sem_rede(self):
        proibido = AssertionError("a demonstração tentou usar a rede")
        with (
            mock.patch("socket.create_connection", side_effect=proibido),
            mock.patch("socket.getaddrinfo", side_effect=proibido),
        ):
            codigo, saida, _ = rodar("--demo")
        self.assertEqual(codigo, 0)
        self.assertIn("dados são fictícios", saida)

    def test_grava_todos_os_formatos_so_para_o_dono(self):
        codigo, _, _ = rodar("--demo", "--quieto", "--pasta", str(self.pasta / "nova"))
        arquivos = sorted((self.pasta / "nova").iterdir())
        self.assertEqual(codigo, 0)
        self.assertEqual({a.suffix for a in arquivos}, {".html", ".md", ".json", ".ndjson"})
        if os.name == "posix":
            for arquivo in arquivos:
                self.assertEqual(stat.S_IMODE(arquivo.stat().st_mode), 0o600)

    def test_traco_escreve_so_o_formato_pedido(self):
        _, saida, _ = rodar("--demo", "--json", "-")
        self.assertEqual(json.loads(saida)["contexto"]["alvo"], demo.DOMINIO)

    def test_codigos_de_saida(self):
        self.assertEqual(rodar("--demo", "--quieto", "--falhar-em", "alta")[0], 3)
        self.assertEqual(rodar("--demo", "--quieto", "--falhar-em", "critica")[0], 0)

    def test_sem_nenhuma_fonte_nao_sai_com_sucesso(self):
        # Em um agendamento, silêncio não pode parecer aprovação.
        with mock.patch.object(cli, "montar_meios", lambda *_: montar(zona=SEM_REDE)):
            codigo, _, erros = rodar(D, "--quieto", "--falhar-em", "alta")
        self.assertEqual(codigo, 1)
        self.assertIn("Nenhuma fonte respondeu", erros)

    def test_comparacao_pela_linha_de_comando(self):
        base = self.pasta / "base.json"
        rodar("--demo", "--quieto", "--json", str(base))
        codigo, saida, _ = rodar("--demo", "--anterior", str(base))
        self.assertEqual(codigo, 0)
        self.assertIn("O que mudou desde 29/12/2026", saida)

    def test_erros_de_uso_explicam_o_motivo(self):
        lista = self.pasta / "lista.txt"
        lista.write_text("empresa.com.br\ncom.br\n", encoding="utf-8")
        casos = {
            (): "informe um alvo",
            ("com.br",): "sufixo público",
            ("10.0.0.1",): "não um endereço IP",
            (D, "--cnpj", "12.345.678/0001-00"): "dígitos verificadores",
            ("12.345.678/0001-00",): "dígitos verificadores",
            ("1234567000195",): "zero do começo",
            (CNPJ_A, "--cnpj", CNPJ_B): "CNPJs diferentes",
            (D, "--demo"): "informe um alvo",
            (D, "--desde", "99"): "quatro dígitos",
            (D, "--github", "../x"): "GitHub inválido",
            (D, "--dns", "servidor"): "--dns aceita",
            (D, "--tempo", "0"): "--tempo aceita",
            (D, "--anterior", "/nao/existe"): "não consegui ler",
            ("--lista", str(lista)): "linha 2",
            ("--lista", str(lista), "--cnpj", "x"): "--lista não combina",
        }
        for argumentos, motivo in casos.items():
            with self.subTest(argumentos):
                codigo, saida, erros = rodar(*argumentos)
                self.assertEqual((codigo, saida), (2, ""))
                self.assertIn(motivo, erros)

    def test_le_lista(self):
        lista = self.pasta / "lista.csv"
        lista.write_text(
            "\ufeff# fornecedores\nhttps://www.empresa.com.br/;12.ABC.345/01DE-35\n\n"
            "outra.com.br # sem CNPJ\nwww.empresa.com.br\n"
            f"12.ABC.345/01DE-35\n12abc34501de35\n{CNPJ_B}\n",
            encoding="utf-8",
        )
        alvos = cli.ler_lista(str(lista))
        self.assertEqual(
            [(a.host, a.cnpj) for a in alvos],
            [
                ("www.empresa.com.br", CNPJ_A),
                ("outra.com.br", None),
                ("", CNPJ_A),
                ("", CNPJ_B),
            ],
        )

    def test_cnpj_como_alvo(self):
        chamadas = []

        def meios(_, alvo, __):
            chamadas.append(alvo)
            return so_cnpj(fontes={"https://brasilapi.com.br/": RECEITA})

        with mock.patch.object(cli, "montar_meios", meios):
            for argumentos in (
                (CNPJ_A,),
                ("--cnpj", "12.ABC.345/01DE-35"),
                (CNPJ_A, "--cnpj", CNPJ_A),
            ):
                pasta = self.pasta / str(len(chamadas))
                self.assertEqual(rodar(*argumentos, "--quieto", "--pasta", str(pasta))[0], 0)
                self.assertEqual(chamadas[-1], cli.Alvo("", CNPJ_A))
                nomes = {a.name.split("_")[0] for a in pasta.iterdir()}
                self.assertEqual(nomes, {"12.ABC.345-01DE-35"})
        contexto = cli.montar_meios(
            cli.criar_analisador().parse_args([CNPJ_A]), chamadas[0], AGORA
        ).contexto
        self.assertEqual((contexto.alvo, contexto.dominio), ("12.ABC.345/01DE-35", ""))

    def test_lista_termina_com_resumo_do_maior_risco_para_o_menor(self):
        lista = self.pasta / "lista.txt"
        lista.write_text(
            "calmo.com.br\nbaixado.com.br;12.ABC.345/01DE-35\n12ABC34501DE35\n", encoding="utf-8"
        )

        def meios(_, alvo, __):
            baixada = {**RECEITA, "descricao_situacao_cadastral": "BAIXADA"}
            if not alvo.host:
                return so_cnpj()
            fontes = {"https://brasilapi.com.br/": baixada} if alvo.cnpj else {}
            zona = {(alvo.host, "NS"): ["a.x", "b.x"]}
            return montar(alvo.host, fontes=fontes, zona=zona, cnpj=alvo.cnpj)

        with mock.patch.object(cli, "montar_meios", meios):
            codigo, saida, _ = rodar(
                "--lista", str(lista), "--pasta", str(self.pasta / "d"), "--falhar-em", "critica"
            )
        self.assertEqual(codigo, 3)
        resumo = saida[saida.rindex("Fornecedor ") :].splitlines()
        self.assertTrue(resumo[1].startswith("baixado.com.br (12.ABC.345/01DE-35)  crítico"))
        self.assertTrue(resumo[2].startswith("calmo.com.br"))
        self.assertTrue(resumo[3].startswith("12.ABC.345/01DE-35   "))
        self.assertEqual(len(list((self.pasta / "d").iterdir())), 12)

    def test_valor_do_contrato(self):
        for texto, valor in {
            "80000": 80000,
            "80.000": 80000,
            "80.000,50": 80000.5,
            "80000.50": 80000.5,
            "R$ 1.234.567,89": 1234567.89,
        }.items():
            with self.subTest(texto):
                self.assertEqual(cli._valor(texto), valor)
        self.assertEqual(rodar(D, "--contrato", "muito")[0], 2)

    def test_regras(self):
        codigo, saida, _ = rodar("--regras")
        self.assertEqual(codigo, 0)
        self.assertEqual(len(re.findall(r"^### ", saida, re.MULTILINE)), len(CATALOGO))


class Documentacao(unittest.TestCase):
    def test_opcoes_citadas_no_readme_existem(self):
        ajuda = cli.criar_analisador().format_help()
        texto = (RAIZ / "README.md").read_text(encoding="utf-8")
        comandos = "\n".join(re.findall(r"```(?:bash|console)\n(.*?)```", texto, re.DOTALL))
        linhas = [linha for linha in comandos.splitlines() if "b2brecon" in linha]
        self.assertTrue(linhas)
        for opcao in re.findall(r"(?<!\S)--[a-z-]+", "\n".join(linhas)):
            self.assertIn(opcao, ajuda)
        self.assertIn(f"São {len(CATALOGO)} verificações", texto)
        self.assertIn(f"reports {len(CATALOGO)} checks", texto)
