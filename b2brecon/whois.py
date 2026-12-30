"""Cliente WHOIS (RFC 3912), usado quando o registro não oferece RDAP.

O protocolo é só isto: abrir a porta 43, enviar o nome e ler até o servidor fechar.
"""

from __future__ import annotations

import re
import socket
import time

from b2brecon.dominio import e_hostname
from b2brecon.rede import ErroFonte, endereco_publico, explicar

_REFERENCIA = re.compile(r"^\s*(?:whois|refer):\s*(\S+)", re.IGNORECASE | re.MULTILINE)


class ClienteWhois:
    LIMITE = 64_000

    def __init__(self, timeout: float = 10) -> None:
        self.timeout = timeout

    def perguntar(self, servidor: str, consulta: str) -> str:
        try:
            with self._conectar(servidor) as conexao:
                conexao.sendall(consulta.encode("ascii") + b"\r\n")
                dados, limite = b"", time.monotonic() + 2 * self.timeout
                while len(dados) < self.LIMITE and time.monotonic() < limite:
                    parte = conexao.recv(8192)
                    if not parte:
                        break
                    dados += parte
        except OSError as erro:
            raise ErroFonte(f"WHOIS em {servidor}: {explicar(erro)}") from None
        try:
            return dados.decode("utf-8")
        except UnicodeDecodeError:
            return dados.decode("latin-1")

    def _conectar(self, servidor: str) -> socket.socket:
        return socket.create_connection((servidor, 43), self.timeout)

    def consultar(self, dominio: str) -> str:
        """Pergunta à IANA qual servidor cuida do TLD e consulta esse servidor."""
        tld = dominio.rsplit(".", 1)[-1]
        referencia = _REFERENCIA.search(self.perguntar("whois.iana.org", tld))
        if not referencia:
            raise ErroFonte(f"o registro .{tld} não oferece RDAP nem WHOIS")
        servidor = referencia.group(1).lower()
        if not e_hostname(servidor) or not self._publico(servidor):
            raise ErroFonte("a IANA indicou um servidor WHOIS inválido")
        return self.perguntar(servidor, dominio)

    @staticmethod
    def _publico(servidor: str) -> bool:
        try:
            enderecos = {str(i[4][0]) for i in socket.getaddrinfo(servidor, 43)}
        except OSError:
            return False
        return bool(enderecos) and all(endereco_publico(e.split("%")[0]) for e in enderecos)
