"""CNPJ, domínio, texto e datas."""

import unittest

from b2brecon import cnpj, dominio, texto
from b2brecon.coleta import dias_desde, ler_data
from tests.apoio import AGORA


class CNPJ(unittest.TestCase):
    def test_exemplo_oficial_do_formato_alfanumerico(self):
        # Publicado pela Receita Federal na nota sobre o CNPJ alfanumérico.
        self.assertEqual(cnpj.digitos_verificadores("12ABC34501DE"), "35")
        self.assertTrue(cnpj.valido("12.ABC.345/01DE-35"))

    def test_primeiro_alfanumerico_emitido(self):
        # Filial do Banco do Brasil, 31/07/2026. Mesma raiz da matriz, só a ordem tem letras.
        self.assertTrue(cnpj.valido("00.000.000/E08G-12"))
        self.assertEqual(cnpj.raiz("00.000.000/E08G-12"), cnpj.raiz("00.000.000/0001-91"))

    def test_formato_numerico_continua_valendo(self):
        self.assertTrue(cnpj.valido("00.000.000/0001-91"))
        self.assertTrue(cnpj.valido("11222333000181"))

    def test_recusa_numeros_errados(self):
        for errado in ("00.000.000/0001-92", "0" * 14, "1" * 14, "123", "", "12ABC34501DEAA"):
            with self.subTest(errado):
                self.assertFalse(cnpj.valido(errado))

    def test_extrai_do_texto_sem_inventar(self):
        rodape = (
            "Pedido 12345678901234 | CNPJ: 11222333000181 | 12.ABC.345/01DE-35 | "
            "11.111.111/1111-11 | 12.ABC.345/01DE-35"
        )
        self.assertEqual(cnpj.extrair(rodape), ["11222333000181", "12ABC34501DE35"])

    def test_reconhece_o_que_foi_digitado_como_cnpj(self):
        for texto_ in ("12.ABC.345/01DE-35", " 12abc34501de35 ", "65.763.393/0001-3", "191"):
            esperado = texto_ != "65.763.393/0001-3"
            with self.subTest(texto_):
                self.assertEqual(cnpj.parece(texto_), esperado)
        for alvo in ("empresa.com.br", "https://99.com.br/", "10.0.0.1", "3m.com.br"):
            with self.subTest(alvo):
                self.assertFalse(cnpj.parece(alvo))

    def test_matriz_e_filial_tem_a_mesma_raiz(self):
        self.assertEqual(cnpj.raiz("12.ABC.345/01DE-35"), cnpj.raiz("12ABC3450002XX"))


class Dominio(unittest.TestCase):
    def test_normaliza_url_e_acento(self):
        self.assertEqual(
            dominio.normalizar("https://user:x@App.Empresa.com.br:8443/a?b#c"),
            "app.empresa.com.br",
        )
        self.assertEqual(dominio.normalizar("ação.com.br"), "xn--ao-siap.com.br")
        self.assertEqual(dominio.normalizar("empresa.com.br."), "empresa.com.br")

    def test_acha_o_dominio_registravel(self):
        casos = {
            "www.empresa.com.br": "empresa.com.br",
            "a.b.empresa.dev.br": "empresa.dev.br",
            "fulano.silva.nom.br": "fulano.silva.nom.br",
            "secretaria.sp.gov.br": "secretaria.sp.gov.br",
            "www.empresa.com.pt": "empresa.com.pt",
            "app.empresa.pt": "empresa.pt",
            "empresa.vercel.app": "empresa.vercel.app",
        }
        for host, esperado in casos.items():
            with self.subTest(host):
                self.assertEqual(dominio.registravel(host), esperado)

    def test_recusa_o_que_nao_e_dominio_de_empresa(self):
        for entrada in (
            "com.br",
            "vercel.app",
            "localhost",
            "127.0.0.1",
            "[::1]:80",
            "-oProxyCommand=x",
            "a b.com",
            "$(id).com",
            "empresa..br",
            "x" * 64 + ".com",
            "",
        ):
            with self.subTest(entrada), self.assertRaises(dominio.AlvoInvalido):
                dominio.registravel(dominio.normalizar(entrada))

    def test_pertence_nao_confunde_sufixo_de_texto(self):
        self.assertTrue(dominio.pertence("a.empresa.com", "empresa.com"))
        self.assertFalse(dominio.pertence("outraempresa.com", "empresa.com"))


class Texto(unittest.TestCase):
    def test_remove_sequencias_que_controlam_o_terminal(self):
        casos = {
            "a\x1b[2Jb": "ab",
            "a\x1b[31;1mb\x1b[0m": "ab",
            "a\x1b]0;titulo\x07b": "ab",
            "a\x1b]8;;http://mal\x1b\\link\x1b]8;;\x1b\\b": "alinkb",
            "a\x1bPq#0\x1b\\b": "ab",
            "a\x9b31mb": "ab",
            "a\rb\nc\td": "a b c d",
            "a\u202egnp.exe": "agnp.exe",
            "a\u200bb\x00\x08c": "abc",
        }
        for bruto, esperado in casos.items():
            with self.subTest(bruto):
                self.assertEqual(texto.limpar(bruto), esperado)

    def test_corta_texto_longo(self):
        self.assertEqual(texto.limpar("x" * 500, 10), "x" * 9 + "…")

    def test_mascara_nome_de_pessoa(self):
        self.assertEqual(texto.mascarar_nome("MARIA da Silva e Souza"), "M. da S. e S.")

    def test_formatos(self):
        self.assertEqual(texto.dinheiro(1234567.5), "R$ 1.234.567,50")
        self.assertEqual(texto.duracao(1), "1 dia")
        self.assertEqual(texto.duracao(400), "1 ano e 1 mês")
        self.assertEqual(texto.duracao(3650), "10 anos")
        self.assertEqual(texto.enumerar(["a", "b", "c"], 2), "a, b e mais 1")
        self.assertEqual(texto.data_br("lixo"), "?")


class Datas(unittest.TestCase):
    def test_entende_os_formatos_das_fontes(self):
        for bruta in (
            "2009-05-28",
            "2009-05-28T10:11:12Z",
            "2009-05-28T10:11:12.1234567Z",
            "2009-05-28T10:11:12+00:00",
            "2009-05-28 10:11:12",
            "20090528",
            "28/05/2009",
            "28/05/2009 00:00:00",
            "28-May-2009",
            "28 May 2009",
        ):
            with self.subTest(bruta):
                self.assertEqual(ler_data(bruta), "2009-05-28")

    def test_converte_para_utc(self):
        self.assertEqual(ler_data("2009-05-28T23:30:00-03:00"), "2009-05-29")

    def test_nao_inventa_data(self):
        for bruta in (None, "", "Sem informação", "0000-00-00", "99/99/9999"):
            with self.subTest(bruta):
                self.assertIsNone(ler_data(bruta))

    def test_dias(self):
        self.assertEqual(dias_desde("2026-12-28", AGORA), 1)
        self.assertEqual(dias_desde("2027-01-01", AGORA), -3)
        self.assertIsNone(dias_desde(None, AGORA))
