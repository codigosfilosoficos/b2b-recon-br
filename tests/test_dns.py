"""Mensagens DNS, transporte por UDP e TCP, e resistência a respostas malformadas."""

import base64
import contextlib
import random
import socket
import struct
import threading
import unittest

from b2brecon import dns
from b2brecon.rede import ClienteFontes, ErroFonte, Resposta


def responder(consulta, *registros, codigo=0, sinais=0x8180):
    """Monta uma resposta. Cada registro é (tipo, dados), sempre sobre o nome perguntado."""
    identificador = struct.unpack_from("!H", consulta)[0]
    fim = consulta.index(b"\0", 12) + 5
    saida = struct.pack("!6H", identificador, sinais | codigo, 1, len(registros), 0, 0)
    saida += consulta[12:fim]
    for tipo, dados in registros:
        # 0xC00C é um ponteiro de compressão para o nome da pergunta.
        saida += struct.pack("!HHHIH", 0xC00C, dns.TIPOS[tipo], 1, 60, len(dados)) + dados
    return saida


def txt(*pedacos):
    return b"".join(bytes([len(p)]) + p for p in pedacos)


class Mensagem(unittest.TestCase):
    def test_vetor_do_rfc_8484(self):
        esperado = "AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB"
        consulta = dns.montar("www.example.com", "A", estendida=False)
        self.assertEqual(base64.urlsafe_b64encode(consulta).rstrip(b"=").decode(), esperado)

    def test_pede_para_nao_repassar_a_subrede(self):
        consulta = dns.montar("a.com", "A")
        # Opção 8 (Client Subnet), 4 bytes: IPv4 com prefixo de origem zero.
        self.assertTrue(consulta.endswith(b"\x00\x08\x00\x04\x00\x01\x00\x00"))

    def test_le_cada_tipo(self):
        ponteiro = b"\xc0\x0c"
        casos = [
            ("A", bytes([192, 0, 2, 1]), "192.0.2.1", 0),
            ("AAAA", bytes.fromhex("20010db8" + "0" * 23 + "1"), "2001:db8::1", 0),
            ("MX", b"\x00\x0a\x02mx" + ponteiro, "mx.empresa.com.br", 10),
            ("MX", b"\x00\x00\x00", "", 0),
            ("NS", b"\x02ns" + ponteiro, "ns.empresa.com.br", 0),
            ("TXT", txt(b"v=spf1 ip4:", b"192.0.2.1 -all"), "v=spf1 ip4:192.0.2.1 -all", 0),
            ("CAA", b"\x00\x05issueletsencrypt.org", "issue letsencrypt.org", 0),
        ]
        for tipo, dados, valor, preferencia in casos:
            with self.subTest(tipo=tipo, valor=valor):
                consulta = dns.montar("empresa.com.br", tipo)
                r = dns.interpretar(responder(consulta, (tipo, dados)), "empresa.com.br", tipo)
                self.assertEqual(r.registros[0].valor, valor)
                self.assertEqual(r.registros[0].preferencia, preferencia)

    def test_distingue_inexistente_de_vazio(self):
        consulta = dns.montar("a.com", "A")
        self.assertFalse(dns.interpretar(responder(consulta, codigo=3), "a.com", "A").nome_existe)
        self.assertTrue(dns.interpretar(responder(consulta), "a.com", "A").nome_existe)

    def test_le_o_sinal_de_dnssec(self):
        consulta = dns.montar("a.com", "A")
        r = dns.interpretar(responder(consulta, sinais=0x81A0), "a.com", "A")
        self.assertTrue(r.autenticada)

    def test_recusa_resposta_de_outra_pergunta(self):
        outra = responder(dns.montar("mal.com", "A"), ("A", b"\x01\x02\x03\x04"))
        with self.assertRaises(dns.ErroDNS):
            dns.interpretar(outra, "a.com", "A")
        with self.assertRaises(dns.ErroDNS):
            dns.interpretar(responder(dns.montar("a.com", "A", 7)), "a.com", "A", 8)

    def test_ponteiro_circular_nao_trava(self):
        consulta = dns.montar("a.com", "A", estendida=False)
        laco = consulta[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + consulta[12:]
        laco += struct.pack("!H", 0xC000 | len(laco)) + b"\0" * 10
        with self.assertRaises(dns.ErroDNS):
            dns.interpretar(laco, "a.com", "A")

    def test_lixo_sempre_vira_erro_dns(self):
        sorteio = random.Random(2026)
        consulta = dns.montar("empresa.com.br", "MX")
        base = responder(
            consulta, ("MX", b"\x00\x0a\x02mx\xc0\x0c"), ("MX", b"\x00\x05\x01b\xc0\x0c")
        )
        for _ in range(5000):
            pacote = bytearray(base)
            for _ in range(sorteio.randint(1, 5)):
                pacote[sorteio.randrange(len(pacote))] = sorteio.randrange(256)
            pacote = bytes(pacote[: sorteio.randint(0, len(pacote))])
            with contextlib.suppress(dns.ErroDNS):  # qualquer outra exceção derruba o teste
                dns.interpretar(pacote, "empresa.com.br", "MX")


class _DoHFalso(ClienteFontes):
    def __init__(self, respostas):
        super().__init__(1)
        self.respostas = respostas
        self.usados = []

    def obter(self, url, *, dados=None, **_):
        self.usados.append(url)
        resposta = self.respostas[url]
        if isinstance(resposta, Exception):
            raise resposta
        return Resposta(200, url, resposta(dados))


class Consulta(unittest.TestCase):
    def test_passa_para_o_proximo_servidor_e_guarda_em_cache(self):
        cliente = _DoHFalso(
            {
                "https://a/": ErroFonte("fora do ar"),
                "https://b/": lambda q: responder(q, codigo=2),
                "https://c/": lambda q: responder(q, ("A", bytes([192, 0, 2, 9]))),
            }
        )
        resolvedor = dns.Resolvedor(cliente, ("https://a/", "https://b/", "https://c/"))
        self.assertEqual(resolvedor.valores("x.com", "A"), ["192.0.2.9"])
        self.assertEqual(resolvedor.valores("X.com.", "A"), ["192.0.2.9"])
        self.assertEqual(cliente.usados, ["https://a/", "https://b/", "https://c/"])

    def test_falha_total_e_erro_e_nao_lista_vazia(self):
        cliente = _DoHFalso({"https://a/": lambda q: responder(q, codigo=2)})
        with self.assertRaises(dns.ErroDNS):
            dns.Resolvedor(cliente, ("https://a/",)).valores("x.com", "A")

    def test_enderecos_aceita_falha_em_um_dos_tipos(self):
        def so_ipv4(consulta):
            tipo = struct.unpack_from("!H", consulta, consulta.index(b"\0", 12) + 1)[0]
            if tipo == dns.TIPOS["A"]:
                return responder(consulta, ("A", bytes([192, 0, 2, 9])))
            return responder(consulta, codigo=2)

        resolvedor = dns.Resolvedor(_DoHFalso({"https://a/": so_ipv4}), ("https://a/",))
        self.assertEqual(resolvedor.enderecos("x.com"), ["192.0.2.9"])

    def test_udp_truncado_repete_por_tcp(self):
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(udp.close)
        udp.bind(("127.0.0.1", 0))
        porta = udp.getsockname()[1]
        tcp = socket.create_server(("127.0.0.1", porta))
        self.addCleanup(tcp.close)

        def servir():
            consulta, origem = udp.recvfrom(2048)
            udp.sendto(responder(consulta, sinais=0x8380), origem)
            conexao, _ = tcp.accept()
            with conexao:
                tamanho = struct.unpack("!H", conexao.recv(2))[0]
                resposta = responder(conexao.recv(tamanho), ("TXT", txt(b"completa")))
                # Em dois pedaços, para exercitar a leitura parcial.
                pacote = struct.pack("!H", len(resposta)) + resposta
                conexao.sendall(pacote[:9])
                conexao.sendall(pacote[9:])

        servidor = threading.Thread(target=servir, daemon=True)
        servidor.start()
        resolvedor = dns.Resolvedor(ClienteFontes(1), ("127.0.0.1",), 3, porta)
        self.assertEqual(resolvedor.valores("grande.com", "TXT"), ["completa"])
        servidor.join(3)
