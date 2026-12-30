"""Subdomínios públicos, a partir dos logs de transparência de certificados."""

from __future__ import annotations

import ipaddress
import secrets
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

from b2brecon.coleta import Meios, ler_data
from b2brecon.dns import ErroDNS
from b2brecon.dominio import classificar, e_hostname, pertence
from b2brecon.modelo import Subdominio, Superficie
from b2brecon.rede import ErroFonte

# Resolver milhares de nomes seria lento e grosseiro com os servidores DNS.
MAX_RESOLVIDOS = 1000
# O Cert Spotter entrega a lista em páginas e limita as consultas por hora.
MAX_PAGINAS = 5

_REDES_INTERNAS = [
    ipaddress.ip_network(r)
    for r in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "fc00::/7",
        "fe80::/10",
        "::1/128",
    )
]


def e_interno(ip: str) -> bool:
    endereco = ipaddress.ip_address(ip)
    return any(endereco in rede for rede in _REDES_INTERNAS if rede.version == endereco.version)


def coletar(meios: Meios) -> tuple[Superficie, list[str]]:
    """Reúne nomes dos logs de certificado. Devolve os fatos e os avisos das fontes que falharam."""
    dominio = meios.contexto.dominio
    superficie = Superficie()
    vistos, avisos = _reunir(meios, dominio, superficie)
    superficie.certificado_curinga = f"*.{dominio}" in vistos

    nomes = {n[2:] if n.startswith("*.") else n for n in vistos}
    nomes = {n for n in nomes if pertence(n, dominio) and e_hostname(n.replace("_", "-"))}
    nomes.discard(dominio)
    superficie.total = len(nomes)
    # Se precisar cortar, ficam primeiro os nomes que mais interessam.
    ordenados = sorted(nomes, key=lambda n: (not classificar(n, dominio)[0], n.count("."), n))
    escolhidos = ordenados[:MAX_RESOLVIDOS]
    superficie.analisados = len(escolhidos)
    superficie.parcial |= len(escolhidos) < len(nomes)
    superficie.ativos = _ativos(meios, escolhidos)
    return superficie, avisos


# --- Logs de certificado -----------------------------------------------------


def _reunir(meios: Meios, dominio: str, superficie: Superficie) -> tuple[set[str], list[str]]:
    """Nomes como aparecem nos certificados, inclusive curingas e nomes de outros domínios."""
    avisos = []
    principais: list[str] = []
    outros: list[str] = []
    with ThreadPoolExecutor(2) as grupo:
        crtsh = grupo.submit(_crtsh, meios, dominio)
        certspotter = grupo.submit(_certspotter, meios, dominio)
    try:
        principais, superficie.primeiro_certificado = crtsh.result()
        superficie.fontes.append("crt.sh")
    except ErroFonte as erro:
        avisos.append(f"crt.sh: {erro}")
    try:
        outros, ultimo = certspotter.result()
        superficie.fontes.append("Cert Spotter")
        if not principais:
            outros += _outras_paginas(meios, dominio, ultimo)
    except ErroFonte as erro:
        avisos.append(f"Cert Spotter: {erro}")

    # Só o crt.sh traz também os certificados vencidos. Se ele voltar vazio e a outra fonte
    # tiver nomes, a resposta dele não serve como lista completa.
    superficie.parcial = "crt.sh" not in superficie.fontes or bool(outros and not principais)
    if not superficie.fontes:
        try:
            outros = _hackertarget(meios, dominio)
            superficie.fontes.append("HackerTarget")
        except ErroFonte as erro:
            raise ErroFonte("; ".join([*avisos, f"HackerTarget: {erro}"])) from None
    return {n.strip().lower().rstrip(".") for n in principais + outros}, avisos


def _registros(dados: Any) -> list[dict[str, Any]]:
    if not isinstance(dados, list) or not all(isinstance(d, dict) for d in dados):
        raise ErroFonte("resposta inesperada")
    return dados


def _crtsh(meios: Meios, dominio: str) -> tuple[list[str], str | None]:
    """Nomes de todos os certificados já emitidos e a data do primeiro."""
    url = f"https://crt.sh/?q={quote('%.' + dominio)}&output=json"
    certificados = _registros(meios.fontes.json(url, timeout=30, limite=30_000_000))
    nomes = [n for c in certificados for n in str(c.get("name_value") or "").splitlines()]
    datas = [ler_data(c.get("not_before")) for c in certificados]
    return nomes, min((d for d in datas if d), default=None)


def _certspotter(meios: Meios, dominio: str, apos: str = "") -> tuple[list[str], str]:
    """Uma página de certificados ainda válidos e o marcador que leva à próxima."""
    url = (
        f"https://api.certspotter.com/v1/issuances?domain={quote(dominio)}"
        "&include_subdomains=true&expand=dns_names"
    )
    if apos:
        url += f"&after={quote(apos, safe='')}"
    emissoes = _registros(meios.fontes.json(url, timeout=20, limite=10_000_000))
    nomes = [str(n) for e in emissoes for n in e.get("dns_names") or []]
    return nomes, str(emissoes[-1].get("id") or "") if emissoes else ""


def _outras_paginas(meios: Meios, dominio: str, ultimo: str) -> list[str]:
    """Segue a lista até a página vazia. Se o limite por hora chegar antes, fica com o que veio."""
    nomes: list[str] = []
    for _ in range(MAX_PAGINAS - 1):
        if not ultimo:
            break
        try:
            pagina, ultimo = _certspotter(meios, dominio, ultimo)
        except ErroFonte:
            break
        nomes += pagina
    return nomes


def _hackertarget(meios: Meios, dominio: str) -> list[str]:
    resposta = meios.fontes.obter(
        f"https://api.hackertarget.com/hostsearch/?q={quote(dominio)}", limite=2_000_000
    )
    linhas = resposta.texto().splitlines()
    if not any("," in linha for linha in linhas):
        raise ErroFonte("sem resultados ou limite diário atingido")
    return [linha.split(",")[0] for linha in linhas]


# --- DNS ---------------------------------------------------------------------


@dataclass(frozen=True)
class _Destino:
    """Para onde um nome aponta."""

    ips: tuple[str, ...]
    apelidos: tuple[str, ...]  # cadeia de CNAME, do primeiro ao último
    orfao: bool

    def explicado_por(self, sorteado: _Destino | None) -> bool:
        """Verdadeiro se um nome sorteado no mesmo nível recebe a mesma resposta."""
        if sorteado is None:
            return False
        if self.apelidos or sorteado.apelidos:
            # O fim da cadeia muda com a região e a carga; o primeiro salto é do alvo.
            return self.apelidos[:1] == sorteado.apelidos[:1]
        return set(self.ips) <= set(sorteado.ips)


def _ativos(meios: Meios, nomes: list[str]) -> list[Subdominio]:
    """Registros que respondem no DNS, com os nomes de cada curinga reunidos em um só.

    Com um curinga em `*.hml.empresa.com.br`, qualquer nome abaixo dele responde, até o que
    já foi apagado. Por isso cada nível é testado com um nome sorteado, que ninguém criou.
    """
    dominio = meios.contexto.dominio
    destinos = _resolver_todos(meios, nomes)
    niveis = {nivel for nome in destinos for nivel in _acima(nome, dominio)}
    sorteio = f"b2brecon-{secrets.token_hex(6)}"
    sorteados = _resolver_todos(meios, [f"{sorteio}.{nivel}" for nivel in sorted(niveis)])

    ativos: list[Subdominio] = []
    curingas: dict[str, Subdominio] = {}
    for nome, destino in destinos.items():
        dono = ""
        for nivel in _acima(nome, dominio):
            if not destino.explicado_por(sorteados.get(f"{sorteio}.{nivel}")):
                break
            dono = nivel  # o curinga pode estar mais acima, então a busca continua
        if not dono:
            ativos.append(_descrever(nome, destino, dominio))
            continue
        if dono not in curingas:
            curingas[dono] = _descrever(f"*.{dono}", sorteados[f"{sorteio}.{dono}"], dominio)
        curingas[dono].cobre.append(nome)
    return sorted([*ativos, *curingas.values()], key=lambda s: s.nome)


def _acima(nome: str, dominio: str) -> Iterator[str]:
    """Níveis entre o nome e o domínio: `a.b.x.com` passa por `b.x.com` e `x.com`."""
    while nome != dominio:
        nome = nome.split(".", 1)[1]
        yield nome


def _resolver_todos(meios: Meios, nomes: list[str]) -> dict[str, _Destino]:
    with ThreadPoolExecutor(16) as grupo:
        destinos = grupo.map(lambda nome: _resolver(meios, nome), nomes)
        return {nome: destino for nome, destino in zip(nomes, destinos) if destino}


def _resolver(meios: Meios, nome: str) -> _Destino | None:
    """O destino do nome, se ele responde no DNS ou se aponta para um lugar que sumiu."""
    try:
        resposta = meios.dns.consultar(nome, "A")
        ips = resposta.valores("A")
        if not ips and resposta.nome_existe:
            ips = meios.dns.valores(nome, "AAAA")
    except ErroDNS:
        return None
    apelidos = resposta.valores("CNAME")
    # NXDOMAIN com CNAME na resposta: o apelido existe, o destino não.
    orfao = bool(
        apelidos and not resposta.nome_existe and not pertence(apelidos[-1], meios.contexto.dominio)
    )
    return _Destino(tuple(ips), tuple(apelidos), orfao) if ips or orfao else None


def _descrever(nome: str, destino: _Destino, dominio: str) -> Subdominio:
    return Subdominio(
        nome=nome,
        ips=list(destino.ips),
        cname=destino.apelidos[-1] if destino.apelidos else None,
        orfao=destino.orfao,
        interno=any(e_interno(ip) for ip in destino.ips),
        papel=classificar(nome, dominio)[0],
    )
