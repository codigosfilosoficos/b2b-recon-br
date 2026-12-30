"""Cliente DNS em Python puro: monta e interpreta as mensagens do RFC 1035.

Substitui o comando `dig` e, por padrão, usa DNS sobre HTTPS (RFC 8484). Assim a
ferramenta funciona igual em qualquer sistema e as consultas sobre o fornecedor não
aparecem no DNS da empresa nem do provedor de quem investiga.
"""

from __future__ import annotations

import ipaddress
import secrets
import socket
import struct
import threading
from dataclasses import dataclass, field

from b2brecon.rede import ClienteFontes, ErroFonte, explicar

TIPOS = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "SOA": 6,
    "PTR": 12,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
    "DS": 43,
    "CAA": 257,
}
_NOMES = {numero: nome for nome, numero in TIPOS.items()}

_RESPOSTA, _TRUNCADA, _RECURSIVA, _AUTENTICADA = 0x8000, 0x0200, 0x0100, 0x0020
_OK, _NXDOMAIN = 0, 3

# Opção EDNS Client Subnet com prefixo zero: pede ao resolvedor que não repasse a
# rede de quem pergunta aos servidores do alvo (RFC 7871, seção 7.1.2).
_SEM_SUBREDE = struct.pack("!HHHBB", 8, 4, 1, 0, 0)
_OPT = struct.pack("!BHHIH", 0, 41, 1232, 0, len(_SEM_SUBREDE)) + _SEM_SUBREDE


class ErroDNS(ErroFonte):
    """Não houve resposta confiável. É diferente de "o registro não existe"."""


@dataclass(frozen=True)
class Registro:
    nome: str
    tipo: str
    valor: str
    preferencia: int = 0


@dataclass
class RespostaDNS:
    codigo: int
    autenticada: bool = False
    registros: list[Registro] = field(default_factory=list)

    @property
    def nome_existe(self) -> bool:
        return self.codigo != _NXDOMAIN

    def valores(self, tipo: str) -> list[str]:
        return [r.valor for r in self.registros if r.tipo == tipo]


# --- Formato binário ---------------------------------------------------------


def codificar_nome(nome: str) -> bytes:
    saida = b""
    for rotulo in nome.rstrip(".").split("."):
        dados = rotulo.encode("ascii", "strict")
        if not 0 < len(dados) < 64:
            raise ErroDNS(f"nome inválido para DNS: {nome[:80]}")
        saida += bytes([len(dados)]) + dados
    if len(saida) > 254:
        raise ErroDNS("nome longo demais para DNS")
    return saida + b"\0"


def montar(nome: str, tipo: str, identificador: int = 0, estendida: bool = True) -> bytes:
    """Consulta de uma pergunta. `estendida` acrescenta EDNS e pede o sinal de DNSSEC."""
    sinais = _RECURSIVA | (_AUTENTICADA if estendida else 0)
    cabecalho = struct.pack("!6H", identificador, sinais, 1, 0, 0, int(estendida))
    pergunta = codificar_nome(nome) + struct.pack("!2H", TIPOS[tipo], 1)
    return cabecalho + pergunta + (_OPT if estendida else b"")


def _ler_nome(msg: bytes, pos: int) -> tuple[str, int]:
    """Lê um nome, seguindo ponteiros de compressão sem cair em laço infinito."""
    rotulos: list[str] = []
    fim = -1
    limite = pos  # cada ponteiro precisa voltar no pacote; isso garante o término
    while True:
        tamanho = msg[pos]
        if tamanho & 0xC0 == 0xC0:
            destino = struct.unpack_from("!H", msg, pos)[0] & 0x3FFF
            fim = pos + 2 if fim < 0 else fim
            if destino >= limite:
                raise ErroDNS("ponteiro de compressão inválido")
            pos = limite = destino
        elif tamanho & 0xC0:
            raise ErroDNS("rótulo desconhecido")
        elif tamanho == 0:
            return ".".join(rotulos), pos + 1 if fim < 0 else fim
        else:
            rotulo = msg[pos + 1 : pos + 1 + tamanho]
            if len(rotulo) < tamanho or len(rotulos) > 127:
                raise ErroDNS("nome truncado")
            rotulos.append(
                "".join(chr(b) if 33 <= b <= 126 and b != 46 else f"\\{b:03d}" for b in rotulo)
            )
            pos += 1 + tamanho


def _ler_valor(msg: bytes, tipo: str, pos: int, fim: int) -> tuple[str, int]:
    dados = msg[pos:fim]
    if tipo in ("A", "AAAA"):
        return str(ipaddress.ip_address(dados)), 0
    if tipo in ("NS", "CNAME", "PTR"):
        return _ler_nome(msg, pos)[0].lower(), 0
    if tipo == "MX":
        return _ler_nome(msg, pos + 2)[0].lower(), struct.unpack_from("!H", dados)[0]
    if tipo == "SOA":
        return _ler_nome(msg, pos)[0].lower(), 0
    if tipo == "TXT":
        # Um TXT longo vem em pedaços de até 255 bytes que devem ser unidos sem espaço.
        partes, i = [], 0
        while i < len(dados):
            partes.append(dados[i + 1 : i + 1 + dados[i]])
            i += 1 + dados[i]
        return b"".join(partes).decode("utf-8", "replace"), 0
    if tipo == "CAA":
        n = dados[1]
        etiqueta = dados[2 : 2 + n].decode("ascii", "replace").lower()
        return f"{etiqueta} {dados[2 + n :].decode('ascii', 'replace')}", 0
    return dados.hex(), 0


def interpretar(msg: bytes, nome: str, tipo: str, identificador: int = 0) -> RespostaDNS:
    """Interpreta a resposta e confere se ela é mesmo para a pergunta feita."""
    try:
        ident, sinais, perguntas, respostas, _, _ = struct.unpack_from("!6H", msg)
        if ident != identificador or not sinais & _RESPOSTA or perguntas != 1:
            raise ErroDNS("resposta não corresponde à consulta")
        if sinais & _TRUNCADA:
            raise RespostaTruncada("resposta truncada")
        perguntado, pos = _ler_nome(msg, 12)
        tipo_perguntado = struct.unpack_from("!H", msg, pos)[0]
        if perguntado.lower() != nome.lower().rstrip(".") or tipo_perguntado != TIPOS[tipo]:
            raise ErroDNS("resposta não corresponde à consulta")
        pos += 4

        resultado = RespostaDNS(sinais & 0x000F, bool(sinais & _AUTENTICADA))
        for _ in range(respostas):
            dono, pos = _ler_nome(msg, pos)
            numero, classe, _, tamanho = struct.unpack_from("!HHIH", msg, pos)
            pos += 10
            if pos + tamanho > len(msg):
                raise ErroDNS("resposta incompleta")
            if classe == 1 and numero in _NOMES:
                valor, preferencia = _ler_valor(msg, _NOMES[numero], pos, pos + tamanho)
                resultado.registros.append(
                    Registro(dono.lower(), _NOMES[numero], valor, preferencia)
                )
            pos += tamanho
        return resultado
    except (IndexError, struct.error, ValueError):
        raise ErroDNS("resposta malformada") from None


class RespostaTruncada(ErroDNS):
    """O servidor pediu para repetir a consulta por TCP."""


# --- Transporte --------------------------------------------------------------


class Resolvedor:
    """Consulta com cache, tentando o próximo servidor quando um deles falha."""

    # O urllib só fala HTTP/1.1, que o Quad9 deixou de aceitar em DoH no fim de 2025.
    # O Google fica por último porque costuma repassar parte do IP de quem consulta.
    PUBLICOS = (
        "https://cloudflare-dns.com/dns-query",
        "https://dns.google/dns-query",
    )

    def __init__(
        self,
        cliente: ClienteFontes,
        servidores: tuple[str, ...] = PUBLICOS,
        timeout: float = 5,
        porta: int = 53,
    ) -> None:
        self._cliente = cliente
        self._servidores = servidores
        self._timeout = timeout
        self._porta = porta
        self._cache: dict[tuple[str, str], RespostaDNS] = {}
        self._trava = threading.Lock()

    def consultar(self, nome: str, tipo: str) -> RespostaDNS:
        chave = (nome.lower().rstrip("."), tipo)
        with self._trava:
            if chave in self._cache:
                return self._cache[chave]
        ultimo = ErroDNS("nenhum servidor DNS configurado")
        for servidor in self._servidores:
            try:
                if servidor.startswith("https://"):
                    resposta = self._por_https(servidor, *chave)
                else:
                    resposta = self._direto(servidor, *chave)
            except ErroFonte as erro:
                ultimo = ErroDNS(f"DNS: {erro}")
                continue
            if resposta.codigo in (_OK, _NXDOMAIN):
                with self._trava:
                    self._cache[chave] = resposta
                return resposta
            ultimo = ErroDNS(f"DNS: servidor respondeu com o código {resposta.codigo}")
        raise ultimo

    def valores(self, nome: str, tipo: str) -> list[str]:
        return self.consultar(nome, tipo).valores(tipo)

    def enderecos(self, nome: str) -> list[str]:
        """IPv4 e IPv6 do nome. Só falha se as duas consultas falharem."""
        achados: list[str] = []
        erros: list[ErroDNS] = []
        for tipo in ("A", "AAAA"):
            try:
                achados += self.valores(nome, tipo)
            except ErroDNS as erro:
                erros.append(erro)
        if len(erros) == 2:
            raise erros[0]
        return achados

    def _por_https(self, servidor: str, nome: str, tipo: str) -> RespostaDNS:
        midia = "application/dns-message"
        resposta = self._cliente.obter(
            servidor,
            dados=montar(nome, tipo),
            cabecalhos={"Content-Type": midia, "Accept": midia},
            timeout=self._timeout,
            limite=70_000,
            tentativas=1,
        )
        return interpretar(resposta.corpo, nome, tipo)

    def _direto(self, servidor: str, nome: str, tipo: str) -> RespostaDNS:
        identificador = secrets.randbelow(65536)
        consulta = montar(nome, tipo, identificador)
        familia = socket.AF_INET6 if ":" in servidor else socket.AF_INET
        try:
            with socket.socket(familia, socket.SOCK_DGRAM) as udp:
                udp.settimeout(self._timeout)
                # connect() faz o sistema descartar pacotes de qualquer outra origem.
                udp.connect((servidor, self._porta))
                udp.send(consulta)
                try:
                    return interpretar(udp.recv(4096), nome, tipo, identificador)
                except RespostaTruncada:
                    pass
            with socket.create_connection((servidor, self._porta), self._timeout) as tcp:
                tcp.sendall(struct.pack("!H", len(consulta)) + consulta)
                tamanho = struct.unpack("!H", _receber(tcp, 2))[0]
                return interpretar(_receber(tcp, tamanho), nome, tipo, identificador)
        except OSError as erro:
            raise ErroDNS(explicar(erro)) from None


def _receber(conexao: socket.socket, tamanho: int) -> bytes:
    dados = b""
    while len(dados) < tamanho:
        parte = conexao.recv(tamanho - len(dados))
        if not parte:
            raise ErroDNS("conexão encerrada no meio da resposta")
        dados += parte
    return dados
