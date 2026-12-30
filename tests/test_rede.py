"""Clientes HTTP contra servidores locais que se comportam mal."""

import gzip
import http.server
import os
import shutil
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from typing import ClassVar
from unittest import mock

from b2brecon import rede


class Hostil(http.server.BaseHTTPRequestHandler):
    porta = 0
    pedidos: ClassVar[list] = []

    def log_message(self, *_):
        pass

    def responder(self, status=200, corpo=b"ok", **cabecalhos):
        self.send_response(status)
        for nome, valor in cabecalhos.items():
            self.send_header(nome.replace("_", "-"), valor)
        self.send_header("Content-Length", str(len(corpo)))
        self.end_headers()
        self.wfile.write(corpo)

    def do_GET(self):
        type(self).pedidos.append((self.path, dict(self.headers)))
        destinos = {
            "/interno": f"http://interno.test:{self.porta}/segredo",
            "/metadados": f"http://169.254.169.254:{self.porta}/latest",
            "/porta": "https://site.test:22/",
            "/arquivo": "file:///etc/passwd",
            "/invalido": "https://[::1/",
            "/laco": "/laco",
            "/certo": f"http://site.test:{self.porta}/fim",
        }
        if self.path in destinos:
            self.responder(302, Location=destinos[self.path])
        elif self.path.startswith("/longo"):
            self.responder(302, Location=f"/longo{len(self.path)}{self.path[6:]}")
        elif self.path == "/gzip":
            self.responder(200, gzip.compress(b"texto"), Content_Encoding="gzip")
        elif self.path == "/brotli":
            self.responder(200, b"\x8b\x02\x80", Content_Encoding="br")
        elif self.path == "/gigante":
            self.send_response(200)
            self.end_headers()
            for _ in range(200):
                self.wfile.write(b"a" * 65536)
        elif self.path == "/gotas":
            self.wfile.write(b"HTTP/1.1 200 OK\r\nX-Lento: ")
            while True:
                self.wfile.write(b"a")
                time.sleep(0.05)
        else:
            self.responder(200, b"<title>ok</title>", Set_Cookie="a=1")


class Servidor(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, *_):
        pass  # os testes derrubam conexões de propósito


def subir(teste, tratador, contexto=None):
    servidor = Servidor(("127.0.0.1", 0), tratador)
    if contexto:
        servidor.socket = contexto.wrap_socket(
            servidor.socket, server_side=True, do_handshake_on_connect=False
        )
    threading.Thread(target=servidor.serve_forever, daemon=True).start()
    teste.addCleanup(servidor.server_close)
    teste.addCleanup(servidor.shutdown)
    return servidor.server_address[1]


class EnderecoPublico(unittest.TestCase):
    def test_so_aceita_endereco_alcancavel_pela_internet(self):
        for ip in ("8.8.8.8", "2606:4700::1"):
            with self.subTest(ip):
                self.assertTrue(rede.endereco_publico(ip))
        for ip in (
            "10.0.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "fd00::1",
            "::ffff:10.0.0.1",
            "64:ff9b::a00:1",
            "2002:a00:1::",
        ):
            with self.subTest(ip):
                self.assertFalse(rede.endereco_publico(ip))


class SiteHostil(unittest.TestCase):
    nomes: ClassVar[dict] = {"site.test": ["127.0.0.1"], "interno.test": ["10.0.0.5"]}

    def setUp(self):
        Hostil.pedidos = []
        self.porta = Hostil.porta = subir(self, Hostil)
        self.cliente = self.criar()

    def criar(self, timeout=2):
        return rede.ClienteAlvo(
            lambda host: self.nomes.get(host, []),
            timeout,
            permitido=lambda ip: ip == "127.0.0.1",
            portas=(self.porta,),
        )

    def visitar(self, caminho):
        return self.cliente.visitar(f"http://site.test:{self.porta}{caminho}")

    def test_visita_normal_se_identifica(self):
        visita = self.visitar("/certo")
        self.assertEqual(visita.resposta.status, 200)
        self.assertEqual(len(visita.saltos), 2)
        self.assertEqual(visita.resposta.todos("set-cookie"), ["a=1"])
        self.assertIn("B2B-Recon-BR/", Hostil.pedidos[-1][1]["User-Agent"])

    def test_nao_segue_para_lugar_proibido(self):
        motivos = {
            "/interno": "não público",
            "/metadados": "não resolve",
            "/porta": "porta 22",
            "/arquivo": "recusado",
            "/invalido": "inválido",
            "/laco": "em excesso",
            "/longo": "em excesso",
        }
        for caminho, motivo in motivos.items():
            with self.subTest(caminho):
                visita = self.visitar(caminho)
                self.assertIn(motivo, visita.parada)
                self.assertEqual(visita.resposta.status, 302)
                self.assertLessEqual(len(visita.saltos), 6)
        self.assertNotIn("/segredo", [caminho for caminho, _ in Hostil.pedidos])

    def test_alvo_em_rede_interna_nem_recebe_conexao(self):
        with self.assertRaisesRegex(rede.ErroFonte, "não público"):
            self.cliente.visitar(f"http://interno.test:{self.porta}/")
        self.assertEqual(Hostil.pedidos, [])

    def test_compressao_nao_pedida(self):
        self.assertEqual(self.visitar("/gzip").resposta.corpo, b"texto")
        self.assertEqual(self.visitar("/brotli").resposta.corpo, b"")

    def test_resposta_enorme_e_cortada(self):
        self.assertEqual(len(self.visitar("/gigante").resposta.corpo), rede.ClienteAlvo.MAX_CORPO)

    def test_resposta_a_conta_gotas_tem_prazo(self):
        self.cliente = self.criar(timeout=0.2)
        inicio = time.monotonic()
        with self.assertRaisesRegex(rede.ErroFonte, "tempo esgotado"):
            self.visitar("/gotas")
        self.assertLess(time.monotonic() - inicio, 6)

    def test_porta_fechada_tem_erro_proprio(self):
        with socket.socket() as livre:
            livre.bind(("127.0.0.1", 0))
            self.porta = livre.getsockname()[1]
        self.cliente = self.criar()
        with self.assertRaises(rede.PortaFechada):
            self.visitar("/")


class Fonte(http.server.BaseHTTPRequestHandler):
    vezes: ClassVar[dict] = {}

    def log_message(self, *_):
        pass

    def do_GET(self):
        n = self.vezes[self.path] = self.vezes.get(self.path, 0) + 1
        status, corpo, extras = {
            "/ok": (200, b'{"a": 1}', {}),
            "/gzip": (200, gzip.compress(b'{"a": 2}'), {"Content-Encoding": "gzip"}),
            "/bomba": (200, gzip.compress(b"0" * 30_000_000), {"Content-Encoding": "gzip"}),
            "/instavel": (200 if n > 1 else 503, b'{"a": 3}', {}),
            "/limite": (429, b"", {"Retry-After": "3600"}),
            "/nada": (404, b"", {}),
            "/html": (200, b"<html>manutencao", {}),
            "/http": (302, b"", {"Location": "http://localhost/ok"}),
        }[self.path]
        self.send_response(status)
        for nome, valor in extras.items():
            self.send_header(nome, valor)
        self.send_header("Content-Length", str(len(corpo)))
        self.end_headers()
        self.wfile.write(corpo)


@unittest.skipUnless(shutil.which("openssl"), "precisa do comando openssl")
class ComTLS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pasta = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.pasta.cleanup)
        try:
            cls._emitir("ac", None)
            cls._emitir("localhost", "ac")
            cls._emitir("outro.test", "ac")
        except subprocess.CalledProcessError as erro:
            raise unittest.SkipTest(f"openssl sem suporte: {erro.stderr[:200]}") from None

    @classmethod
    def _emitir(cls, nome, assinante):
        """Cria um certificado de teste, com as extensões que o Python 3.13 passou a exigir."""

        def openssl(*argumentos):
            subprocess.run(
                ["openssl", *argumentos], cwd=cls.pasta.name, check=True, capture_output=True
            )

        extensoes = (
            "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
            "subjectKeyIdentifier=hash\n"
            if assinante is None
            else "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\n"
            f"authorityKeyIdentifier=keyid\nsubjectAltName=DNS:{nome}\n"
        )
        with open(os.path.join(cls.pasta.name, "extensoes"), "w") as arquivo:
            arquivo.write(extensoes)
        openssl("genrsa", "-out", f"{nome}.key", "2048")
        openssl("req", "-new", "-key", f"{nome}.key", "-out", f"{nome}.csr", "-subj", f"/CN={nome}")
        chave = (
            ["-signkey", f"{nome}.key"]
            if assinante is None
            else ["-CA", f"{assinante}.crt", "-CAkey", f"{assinante}.key", "-set_serial", "7"]
        )
        openssl(
            "x509", "-req", "-in", f"{nome}.csr", "-out", f"{nome}.crt", "-days", "2",
            "-extfile", "extensoes", *chave,
        )  # fmt: skip

    def arquivo(self, nome):
        return os.path.join(self.pasta.name, nome)

    def setUp(self):
        sem_proxy = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}
        original = ssl.create_default_context

        def confiando_na_ac_de_teste(*argumentos, **opcoes):
            contexto = original(*argumentos, **opcoes)
            contexto.load_verify_locations(self.arquivo("ac.crt"))
            return contexto

        for remendo in (
            mock.patch.dict(os.environ, sem_proxy, clear=True),
            mock.patch.object(ssl, "create_default_context", confiando_na_ac_de_teste),
            # O urllib guarda a própria referência para a função.
            mock.patch.object(ssl, "_create_default_https_context", confiando_na_ac_de_teste),
        ):
            remendo.start()
            self.addCleanup(remendo.stop)

    def servidor(self, certificado, tratador):
        contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        contexto.load_cert_chain(
            self.arquivo(f"{certificado}.crt"), self.arquivo(f"{certificado}.key")
        )
        return subir(self, tratador, contexto)

    def test_fontes(self):
        Fonte.vezes = {}
        base = f"https://localhost:{self.servidor('localhost', Fonte)}"
        esperas = []
        cliente = rede.ClienteFontes(3, esperas.append)
        self.assertEqual(cliente.json(base + "/ok"), {"a": 1})
        self.assertEqual(cliente.json(base + "/gzip"), {"a": 2})
        self.assertEqual(cliente.json(base + "/instavel"), {"a": 3})
        self.assertEqual(esperas, [1.5])
        erros = {
            "/bomba": "maior que",
            "/limite": "429.*3600 s",
            "/html": "JSON válido",
            "/http": "fora de HTTPS",
        }
        for caminho, motivo in erros.items():
            with self.subTest(caminho), self.assertRaisesRegex(rede.ErroFonte, motivo):
                cliente.json(base + caminho)
        with self.assertRaises(rede.NaoEncontrado):
            cliente.json(base + "/nada")

    def test_certificado_de_outro_nome_vira_achado(self):
        porta = self.servidor("outro.test", Hostil)
        cliente = rede.ClienteAlvo(lambda _: ["127.0.0.1"], 3, lambda _: True, (porta,))
        visita = cliente.visitar(f"https://localhost:{porta}/")
        self.assertIn("mismatch", visita.tls.erro)
        self.assertEqual(visita.resposta.status, 200)

    def test_certificado_valido(self):
        porta = self.servidor("localhost", Hostil)
        cliente = rede.ClienteAlvo(lambda _: ["127.0.0.1"], 3, lambda _: True, (porta,))
        tls = cliente.visitar(f"https://localhost:{porta}/").tls
        self.assertEqual((tls.erro, tls.emissor), ("", "ac"))
        self.assertRegex(tls.expira, r"^\d{4}-\d\d-\d\d$")


class ProxyQueRecusa(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_CONNECT(self):
        self.send_error(403)


class RedeComProxy(unittest.TestCase):
    def test_recusa_do_proxy_tem_mensagem_propria(self):
        proxy = f"http://127.0.0.1:{subir(self, ProxyQueRecusa)}"
        with mock.patch.dict(os.environ, {"https_proxy": proxy, "no_proxy": ""}):
            cliente = rede.ClienteFontes(3, lambda _: None)
            with self.assertRaisesRegex(rede.ErroFonte, "proxy da rede"):
                cliente.obter("https://fonte.example/")


class SoHTTPS(unittest.TestCase):
    def test_fontes_so_aceitam_https(self):
        for url in ("http://localhost/", "file:///etc/passwd", "ftp://localhost/"):
            with self.subTest(url), self.assertRaises(rede.ErroFonte):
                rede.ClienteFontes(1).obter(url)


# O socketserver escreve os erros de conexão derrubada no terminal; aqui eles são esperados.
socketserver.BaseServer.handle_error = lambda *_: None
