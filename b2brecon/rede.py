"""Acesso HTTP, dividido em dois clientes com regras diferentes.

`ClienteFontes` fala com APIs públicas conhecidas e tenta de novo quando faz sentido.

`ClienteAlvo` fala com o site investigado, que é território hostil. Ele resolve o
nome, recusa endereço interno e conecta no IP que acabou de validar. Sem isso, um
alvo mal-intencionado poderia redirecionar a ferramenta para `169.254.169.254` ou
para um painel da rede de quem a executa (SSRF), inclusive trocando a resposta do
DNS entre a checagem e a conexão (DNS rebinding).
"""

from __future__ import annotations

import contextlib
import http.client
import ipaddress
import json
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import warnings
import zlib
from dataclasses import dataclass, field
from typing import Any, Callable

from b2brecon import URL_PROJETO, __version__
from b2brecon.dominio import e_hostname

AGENTE = f"B2B-Recon-BR/{__version__} (+{URL_PROJETO})"

_REDIRECIONA = {301, 302, 303, 307, 308}
_TENTAR_DE_NOVO = {429, 500, 502, 503, 504}
_SEGUROS = "/%:@!$&'()*+,;=~-._"  # caracteres que o caminho da URL pode manter


class ErroFonte(Exception):
    """Uma fonte não respondeu. O dossiê registra o motivo e segue sem ela."""


class NaoEncontrado(ErroFonte):
    """A fonte respondeu e disse que o registro não existe (HTTP 404)."""


class PortaFechada(ErroFonte):
    """O servidor do alvo recusou a conexão, ou seja, nada escuta naquela porta."""


@dataclass
class Resposta:
    status: int
    url: str
    corpo: bytes
    cabecalhos: list[tuple[str, str]] = field(default_factory=list)

    def cabecalho(self, nome: str) -> str | None:
        valores = self.todos(nome)
        return ", ".join(valores) if valores else None

    def todos(self, nome: str) -> list[str]:
        return [v for k, v in self.cabecalhos if k.lower() == nome.lower()]

    def texto(self) -> str:
        tipo = self.cabecalho("content-type") or ""
        charset = "utf-8"
        if "charset=" in tipo.lower():
            charset = tipo.lower().split("charset=", 1)[1].split(";")[0].strip(" \"'")
        try:
            return self.corpo.decode(charset, "replace")
        except LookupError:
            return self.corpo.decode("utf-8", "replace")


def explicar(erro: BaseException) -> str:
    """Traduz exceções de rede para uma frase que ajude a agir."""
    if isinstance(erro, urllib.error.URLError) and isinstance(erro.reason, BaseException):
        erro = erro.reason
    if isinstance(erro, ssl.SSLCertVerificationError):
        return f"certificado não verificado ({erro.verify_message})"
    if isinstance(erro, (socket.timeout, TimeoutError)):
        return "tempo esgotado"
    if isinstance(erro, socket.gaierror):
        return "nome não resolvido"
    if isinstance(erro, ConnectionRefusedError):
        return "conexão recusada"
    if isinstance(erro, (ConnectionResetError, http.client.RemoteDisconnected)):
        return "conexão encerrada pelo servidor"
    if "Tunnel connection failed" in str(erro):
        return "o proxy da rede não liberou o acesso"
    return f"{type(erro).__name__}: {erro}"


class _SoHTTPS(urllib.request.HTTPRedirectHandler):
    """Fonte oficial não deveria rebaixar para HTTP nem trocar de protocolo."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        if not newurl.lower().startswith("https://"):
            raise ErroFonte("redirecionamento para fora de HTTPS recusado")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class ClienteFontes:
    """Cliente das APIs de terceiros: RDAP, Receita, logs de certificado, DNS."""

    def __init__(self, timeout: float = 12, esperar: Callable[[float], None] = time.sleep) -> None:
        self.timeout = timeout
        self._esperar = esperar
        # Montado à mão para não herdar os esquemas file:, ftp: e data: do urllib.
        self._abridor = urllib.request.OpenerDirector()
        for tratador in (
            urllib.request.ProxyHandler(),
            urllib.request.HTTPSHandler(),
            urllib.request.HTTPDefaultErrorHandler(),
            urllib.request.HTTPErrorProcessor(),
            _SoHTTPS(),
        ):
            self._abridor.add_handler(tratador)

    def obter(
        self,
        url: str,
        *,
        dados: bytes | None = None,
        cabecalhos: dict[str, str] | None = None,
        timeout: float | None = None,
        limite: int = 4_000_000,
        tentativas: int = 2,
    ) -> Resposta:
        if not url.startswith("https://"):
            raise ErroFonte("só consulto fontes por HTTPS")
        pedido = urllib.request.Request(  # noqa: S310 - o esquema foi conferido acima
            url, data=dados, headers={"User-Agent": AGENTE, **(cabecalhos or {})}
        )
        for tentativa in range(1, tentativas + 1):
            espera = 1.5 * tentativa
            try:
                with self._abridor.open(pedido, timeout=timeout or self.timeout) as r:
                    corpo = _ler(r, limite)
                    if (r.headers.get("Content-Encoding") or "").lower() == "gzip":
                        corpo = _descomprimir(corpo, limite)
                    return Resposta(r.status, r.url, corpo, r.headers.items())
            except urllib.error.HTTPError as erro:
                with erro:
                    if erro.code == 404:
                        raise NaoEncontrado("registro não encontrado (HTTP 404)") from None
                    motivo = f"HTTP {erro.code}"
                    if erro.code == 429:
                        motivo += ", limite de consultas atingido"
                    if erro.code not in _TENTAR_DE_NOVO:
                        raise ErroFonte(motivo) from None
                    pedida = erro.headers.get("Retry-After") or ""
                    if pedida.isdigit():
                        if int(pedida) > 10:
                            raise ErroFonte(f"{motivo}; tente de novo em {pedida} s") from None
                        espera = float(pedida)
            except (OSError, http.client.HTTPException) as erro:
                motivo = explicar(erro)
                # Insistir não resolve certificado ruim, e depois de esperar o prazo
                # inteiro é melhor seguir para a próxima fonte.
                if "certificado" in motivo or motivo == "tempo esgotado":
                    raise ErroFonte(motivo) from None
            if tentativa < tentativas:
                self._esperar(espera)
        raise ErroFonte(motivo)

    def json(self, url: str, **opcoes: Any) -> Any:
        opcoes.setdefault("cabecalhos", {"Accept": "application/json"})
        resposta = self.obter(url, **opcoes)
        try:
            return json.loads(resposta.corpo.decode("utf-8", "replace"))
        except (ValueError, RecursionError):
            raise ErroFonte("resposta não é um JSON válido") from None


def _ler(fluxo: Any, limite: int) -> bytes:
    corpo: bytes = fluxo.read(limite + 1)
    if len(corpo) > limite:
        raise ErroFonte(f"resposta maior que {limite // 1_000_000} MB")
    return corpo


def _descomprimir(dados: bytes, limite: int) -> bytes:
    """Descomprime com teto de tamanho: um gzip de poucos KB pode virar gigabytes."""
    try:
        descompressor = zlib.decompressobj(31)
        corpo = descompressor.decompress(dados, limite + 1)
    except zlib.error:
        raise ErroFonte("resposta comprimida inválida") from None
    if len(corpo) > limite:
        raise ErroFonte(f"resposta maior que {limite // 1_000_000} MB")
    return corpo


# --- Alvo -------------------------------------------------------------------


@dataclass
class InfoTLS:
    versao: str = ""
    cifra: str = ""
    emissor: str = ""
    expira: str = ""
    nomes: int = 0
    erro: str = ""
    erro_codigo: int = 0


@dataclass
class Visita:
    """Resultado de uma sequência de requisições ao site do alvo."""

    resposta: Resposta
    saltos: list[str]
    tls: InfoTLS | None
    parada: str = ""  # por que a sequência de redirecionamentos foi interrompida


# Faixas IPv6 que carregam um IPv4 dentro (mapeado, NAT64, Teredo e 6to4). Aceitá-las
# permitiria alcançar 10.0.0.1 por um endereço que parece público.
_IPV4_EMBUTIDO = [
    ipaddress.ip_network(rede)
    for rede in ("::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "2001::/32", "2002::/16")
]


def endereco_publico(ip: str) -> bool:
    endereco = ipaddress.ip_address(ip)
    if endereco.version == 6 and any(endereco in rede for rede in _IPV4_EMBUTIDO):
        return False
    return endereco.is_global and not endereco.is_multicast


class _Prazo:
    """Derruba a conexão quando o tempo total acaba.

    O timeout do socket vale por leitura. Um servidor que envia um byte por vez nunca o
    atinge e prenderia a ferramenta para sempre.
    """

    def __init__(self, conexao: socket.socket, segundos: float) -> None:
        self.conexao = conexao
        self.estourou = False
        self._cronometro = threading.Timer(segundos, self._derrubar)
        self._cronometro.daemon = True

    def _derrubar(self) -> None:
        self.estourou = True
        with contextlib.suppress(OSError):  # a conexão pode já ter terminado
            socket.socket.shutdown(self.conexao, socket.SHUT_RDWR)

    def __enter__(self) -> _Prazo:
        self._cronometro.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._cronometro.cancel()
        self.conexao.close()


class ClienteAlvo:
    """Cliente do site investigado: identifica-se, não segue para rede interna e limita tudo."""

    MAX_SALTOS = 5
    MAX_CORPO = 1_500_000

    def __init__(
        self,
        resolver: Callable[[str], list[str]],
        timeout: float = 10,
        permitido: Callable[[str], bool] = endereco_publico,
        portas: tuple[int, ...] = (80, 443),
    ) -> None:
        self._resolver = resolver
        self._permitido = permitido
        self._portas = portas
        self.timeout = timeout

    def _enderecos(self, host: str) -> list[str]:
        ips = self._resolver(host)
        if not ips:
            raise ErroFonte(f"{host} não resolve para nenhum endereço")
        publicos = [ip for ip in ips if self._permitido(ip)]
        if not publicos:
            raise ErroFonte(f"{host} aponta para endereço não público; conexão recusada")
        # IPv4 primeiro: muita rede doméstica e corporativa ainda não tem rota IPv6.
        return sorted(publicos, key=lambda ip: ":" in ip)[:3]

    def _conectar(self, host: str, porta: int) -> socket.socket:
        ultimo: OSError | None = None
        for ip in self._enderecos(host):
            try:
                return socket.create_connection((ip, porta), self.timeout)
            except OSError as erro:
                ultimo = erro
        if isinstance(ultimo, ConnectionRefusedError):
            raise PortaFechada(explicar(ultimo))
        raise ErroFonte(explicar(ultimo) if ultimo else "sem conexão")

    def _pedir(self, url: str, contexto: ssl.SSLContext) -> tuple[Resposta, InfoTLS | None]:
        try:
            partes = urllib.parse.urlsplit(url)
            host = (partes.hostname or "").encode("idna").decode("ascii")
            porta = partes.port or (443 if partes.scheme == "https" else 80)
        except ValueError:  # inclui UnicodeError
            raise ErroFonte("endereço inválido no redirecionamento") from None
        if partes.scheme not in ("http", "https") or not e_hostname(host):
            raise ErroFonte(f"endereço recusado: {url[:80]}")
        if porta not in self._portas:
            raise ErroFonte(f"redirecionamento para a porta {porta} recusado")

        caminho = urllib.parse.quote(partes.path or "/", safe=_SEGUROS)
        if partes.query:
            caminho += "?" + urllib.parse.quote(partes.query, safe=_SEGUROS + "?")
        padrao = porta == (443 if partes.scheme == "https" else 80)
        cabecalhos = {
            "Host": host if padrao else f"{host}:{porta}",
            "User-Agent": AGENTE,
            "Accept": "text/html,*/*;q=0.5",
            "Accept-Encoding": "identity",
            "Connection": "close",
        }

        info: InfoTLS | None = None
        with _Prazo(self._conectar(host, porta), 2 * self.timeout + 2) as p:
            if partes.scheme == "https":
                p.conexao = seguro = contexto.wrap_socket(p.conexao, server_hostname=host)
                info = _ler_tls(seguro)
            pedido = http.client.HTTPConnection(host, porta)
            pedido.sock = p.conexao
            pedido.request("GET", caminho, headers=cabecalhos)
            r = pedido.getresponse()
            corpo, limite = b"", time.monotonic() + self.timeout
            while len(corpo) < self.MAX_CORPO and time.monotonic() < limite:
                parte = r.read1(65_536)
                if not parte:
                    break
                corpo += parte
            if p.estourou:
                raise TimeoutError
        corpo = corpo[: self.MAX_CORPO]
        # Há servidor que comprime mesmo quando o cliente pede para não comprimir.
        codificacao = (r.getheader("content-encoding") or "identity").lower()
        if codificacao == "gzip":
            try:
                corpo = zlib.decompressobj(31).decompress(corpo, self.MAX_CORPO)
            except zlib.error:
                corpo = b""
        elif codificacao != "identity":
            corpo = b""  # brotli e zstd não existem em toda versão do Python
        return Resposta(r.status, url, corpo, r.getheaders()), info

    def visitar(self, url: str) -> Visita:
        """Faz GET e segue redirecionamentos, validando o destino a cada salto.

        Certificado inválido é um achado, não um motivo para parar: o erro fica
        registrado e a leitura dos cabeçalhos continua sem verificação. Nada
        confidencial é enviado nessas requisições.
        """
        contexto = ssl.create_default_context()
        saltos = [url]
        resposta: Resposta | None = None
        tls: InfoTLS | None = None
        while True:
            try:
                try:
                    resposta, info = self._pedir(url, contexto)
                except ssl.SSLCertVerificationError as erro:
                    contexto = _sem_verificar()
                    resposta, info = self._pedir(url, contexto)
                    if info:
                        info.erro = erro.verify_message or "certificado inválido"
                        info.erro_codigo = erro.verify_code
            except (ErroFonte, OSError, http.client.HTTPException) as erro:
                motivo = str(erro) if isinstance(erro, ErroFonte) else explicar(erro)
                if resposta is None:
                    raise (erro if isinstance(erro, ErroFonte) else ErroFonte(motivo)) from None
                return Visita(resposta, saltos[:-1], tls, motivo)
            tls = tls or info

            destino = resposta.cabecalho("location")
            if resposta.status not in _REDIRECIONA or not destino:
                return Visita(resposta, saltos, tls)
            try:
                url = urllib.parse.urljoin(url, destino)
            except ValueError:
                return Visita(resposta, saltos, tls, "endereço inválido no redirecionamento")
            if len(saltos) > self.MAX_SALTOS or url in saltos:
                return Visita(resposta, saltos, tls, "redirecionamento em excesso")
            saltos.append(url)

    def aceita_tls_antigo(self, host: str) -> bool | None:
        """Oferece só TLS 1.0 e 1.1. Devolve None quando não dá para concluir."""
        contexto = _sem_verificar()
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                contexto.minimum_version = ssl.TLSVersion.TLSv1
                contexto.maximum_version = ssl.TLSVersion.TLSv1_1
            contexto.set_ciphers("ALL:@SECLEVEL=0")
        except (ValueError, ssl.SSLError):
            return None  # o OpenSSL desta máquina foi compilado sem as versões antigas
        with _Prazo(self._conectar(host, 443), 2 * self.timeout) as p:
            try:
                p.conexao = antiga = contexto.wrap_socket(p.conexao, server_hostname=host)
            except (ssl.SSLError, ConnectionResetError) as erro:
                # Erro gerado antes de falar com o servidor não prova nada sobre ele.
                locais = ("NO_PROTOCOLS_AVAILABLE", "NO_CIPHERS_AVAILABLE")
                inconclusivo = p.estourou or any(m in str(erro) for m in locais)
                return None if inconclusivo else False
            except OSError:
                return None
            # O LibreSSL do macOS ignora o limite de versão e negocia uma atual.
            return True if antiga.version() in ("TLSv1", "TLSv1.1") else None


def _sem_verificar() -> ssl.SSLContext:
    contexto = ssl.create_default_context()
    contexto.check_hostname = False
    contexto.verify_mode = ssl.CERT_NONE
    return contexto


def _ler_tls(conexao: ssl.SSLSocket) -> InfoTLS:
    info = InfoTLS(versao=conexao.version() or "", cifra=(conexao.cipher() or ("",))[0])
    certificado: dict[str, Any] = conexao.getpeercert() or {}
    if certificado:
        emissor = {k: v for grupo in certificado.get("issuer", ()) for k, v in grupo}
        info.emissor = emissor.get("organizationName") or emissor.get("commonName") or ""
        info.nomes = len(certificado.get("subjectAltName", ()))
        validade = ssl.cert_time_to_seconds(certificado["notAfter"])
        info.expira = time.strftime("%Y-%m-%d", time.gmtime(validade))
    return info
