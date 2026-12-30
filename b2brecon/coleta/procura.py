"""Acha o site de uma empresa a partir do CNPJ.

Nome parecido não basta: o domínio só é aceito com prova de que é da empresa. A prova é o
registro.br, que publica o CNPJ do titular. Para o domínio que a própria empresa declarou
à Receita, também vale a página mostrar o CNPJ.
"""

from __future__ import annotations

import re
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, TypeVar

from b2brecon import cnpj as doc
from b2brecon import dominio
from b2brecon.coleta import Meios, registro, web
from b2brecon.modelo import Empresa
from b2brecon.rede import ErroFonte, NaoEncontrado
from b2brecon.texto import limpar

T = TypeVar("T")

# BrasilAPI e Minha Receita apagam o e-mail do cadastro antes de publicar. O OpenCNPJ, não.
_CADASTRO = "https://api.opencnpj.org/{}?datasets=receita"
MAX_TITULARES = 5  # o registro.br limita consultas seguidas

# Provedores abertos ao público: o domínio do e-mail não diz nada sobre a empresa.
EMAIL_GRATUITO = frozenset(
    """
    bol.com.br gmail.com globo.com hotmail.com hotmail.com.br icloud.com ig.com.br live.com
    msn.com outlook.com outlook.com.br proton.me protonmail.com terra.com.br uol.com.br
    yahoo.com yahoo.com.br ymail.com
    """.split()
)
_FORMA_JURIDICA = re.compile(r"(?<=\w)\W+(?:ltda|limitada|eireli|epp|mei?|s\W{0,2}a)\b.*")
_LIGACOES = frozenset("a as da das de do dos e em na no o os para".split())
_EMPRESARIO_INDIVIDUAL = 2135


def coletar(meios: Meios, cnpj: str, empresa: Empresa | None) -> tuple[str, str]:
    """Devolve o domínio e a prova de que ele é da empresa."""
    falhas: list[str] = []

    def tentar(consulta: Callable[..., T], *argumentos: object) -> T | None:
        # Uma consulta que falha não impede as outras, mas o fim não pode ser "não existe".
        try:
            return consulta(*argumentos)
        except NaoEncontrado:
            return None
        except ErroFonte as erro:
            falhas.append(str(erro))
            return None

    declarado = tentar(_do_email, meios, cnpj)
    if declarado:
        if tentar(_no_cnpj, meios, declarado, cnpj):
            return declarado, "registrado no CNPJ da empresa"
        if tentar(_mostra_cnpj, meios, declarado, cnpj):
            return declarado, "declarado à Receita, e a página mostra o CNPJ"

    nomes = [n for n in palpites(empresa) if n != declarado] if empresa else []
    with ThreadPoolExecutor(8) as grupo:
        # O DNS não tem limite apertado, então ele filtra o que vale perguntar ao registro.br.
        existe = list(grupo.map(lambda n: tentar(meios.dns.valores, n, "NS"), nomes))
    for nome in [n for n, servidores in zip(nomes, existe) if servidores][:MAX_TITULARES]:
        ja_falharam = len(falhas)
        if tentar(_no_cnpj, meios, nome, cnpj):
            return nome, "registrado no CNPJ da empresa"
        if len(falhas) > ja_falharam:
            break  # o registro.br caiu ou limitou as consultas, e insistir só piora

    dica = f". O e-mail do cadastro usa {declarado}, sem prova de que é dela" if declarado else ""
    if falhas:
        raise ErroFonte("; ".join(dict.fromkeys(falhas)) + dica)
    raise NaoEncontrado(f"nenhum domínio comprovado{dica}")


def _do_email(meios: Meios, cnpj: str) -> str | None:
    """Domínio do e-mail do cadastro. O endereço em si não é guardado."""
    dados = meios.fontes.json(_CADASTRO.format(cnpj))
    if not isinstance(dados, dict):
        raise ErroFonte("resposta inesperada do OpenCNPJ")
    try:
        candidato = dominio.registravel(dominio.normalizar(limpar(dados.get("email"), 200)))
    except dominio.AlvoInvalido:
        return None
    return None if candidato in EMAIL_GRATUITO else candidato


def _no_cnpj(meios: Meios, candidato: str, cnpj: str) -> bool:
    """Só o registro.br publica o CNPJ do titular."""
    if not candidato.endswith(".br"):
        return False
    titular = registro.coletar(meios.com_site(candidato)).titular_cnpj
    return titular is not None and doc.raiz(titular) == doc.raiz(cnpj)


def _mostra_cnpj(meios: Meios, candidato: str, cnpj: str) -> bool:
    """Lê a cópia do Wayback Machine, porque ainda não se sabe de quem é o site."""
    do_candidato = meios.com_site(candidato)
    _, captura = web.coletar_historico(do_candidato)
    exibidos = web.cnpjs_arquivados(do_candidato, captura) if captura else None
    return doc.raiz(cnpj) in {doc.raiz(c) for c in exibidos or []}


def palpites(empresa: Empresa) -> list[str]:
    """Domínios prováveis, do nome mais longo para o mais curto.

    Quanto mais longo, menos empresas usam o mesmo nome, e menos consultas são gastas.
    """
    nomes = [empresa.nome_fantasia]
    # A razão social do empresário individual é o nome da pessoa.
    if not empresa.mei and empresa.natureza_codigo != _EMPRESARIO_INDIVIDUAL:
        nomes.append(empresa.razao_social)
    rotulos: set[str] = set()
    for nome in nomes:
        palavras = _palavras(nome)
        for fim in range(1, len(palavras) + 1):
            if palavras[fim - 1] not in _LIGACOES:
                rotulos.add("".join(palavras[:fim]))
                rotulos.add("".join(p for p in palavras[:fim] if p not in _LIGACOES))
    # O registro.br aceita de 2 a 26 caracteres, e não só números.
    aceitos = [r for r in rotulos if 2 <= len(r) <= 26 and not r.isdigit()]
    # Naturezas jurídicas que começam com 3 são entidades sem fins lucrativos.
    sem_fins_lucrativos = (empresa.natureza_codigo or 0) // 1000 == 3
    sufixos = ("org.br", "com.br") if sem_fins_lucrativos else ("com.br",)
    return [f"{r}.{s}" for r in sorted(aceitos, key=lambda r: (-len(r), r)) for s in sufixos]


def _palavras(nome: str) -> list[str]:
    """Palavras sem acento, até a forma jurídica: "Pão & Cia. Ltda - ME" vira pao, cia."""
    texto = unicodedata.normalize("NFKD", nome.lower()).encode("ascii", "ignore").decode()
    return re.findall(r"[a-z0-9]+", _FORMA_JURIDICA.sub("", texto.replace("'", "")))
