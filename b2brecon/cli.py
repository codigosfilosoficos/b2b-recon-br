"""Linha de comando."""

from __future__ import annotations

import argparse
import io
import ipaddress
import json
import os
import re
import shutil
import sys
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path

from b2brecon import __version__, cnpj, dominio
from b2brecon.coleta import Meios
from b2brecon.coleta.github import usuario_valido
from b2brecon.comparacao import Comparacao, ComparacaoInvalida, comparar
from b2brecon.dns import Resolvedor
from b2brecon.modelo import Contexto, Dossie, Fonte, Severidade
from b2brecon.motor import investigar
from b2brecon.rede import ClienteAlvo, ClienteFontes
from b2brecon.regras import CATALOGO
from b2brecon.relatorio import dados, markdown, pagina, terminal
from b2brecon.whois import ClienteWhois

SAIU_BEM, ERRO, USO, LIMITE_ATINGIDO = 0, 1, 2, 3

EXEMPLOS = """\
exemplos:
  b2brecon --demo                                   roda sem internet, com dados fictícios
  b2brecon fornecedor.com.br                        modo passivo, só fontes de terceiros
  b2brecon fornecedor.com.br --ativo --html r.html  visita o site e gera o relatório
  b2brecon 12.ABC.345/01DE-35                       só o CNPJ: ele mesmo procura o site
  b2brecon fornecedor.com.br --cnpj 12.ABC.345/01DE-35 --desde 2009 --contrato 80000
  b2brecon --lista fornecedores.txt --pasta dossies
  b2brecon fornecedor.com.br --anterior ontem.json --falhar-em alta

códigos de saída:
  0  terminou
  1  erro na execução ou nenhuma fonte respondeu
  2  uso incorreto
  3  houve achado na gravidade de --falhar-em ou acima
"""


def criar_analisador() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="b2brecon",
        usage="b2brecon ALVO [opções]\n       b2brecon --lista ARQ [opções]\n"
        "       b2brecon --demo",
        description="Dossiê de risco de um fornecedor brasileiro a partir de fontes públicas.",
        epilog=EXEMPLOS,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        add_help=False,
    )
    g = p.add_argument_group("fornecedor")
    g.add_argument("alvo", nargs="?", help="site ou CNPJ do fornecedor")
    g.add_argument("--lista", metavar="ARQ", help="um por linha: site, CNPJ ou site,CNPJ")
    g.add_argument("--demo", action="store_true", help="usa um fornecedor fictício, sem rede")

    g = p.add_argument_group("o que você já sabe")
    g.add_argument("--cnpj", metavar="N", help="CNPJ de quem assina o contrato")
    g.add_argument("--desde", metavar="ANO", type=int, help="ano de fundação que a empresa divulga")
    g.add_argument("--contrato", metavar="VALOR", type=_valor, help="valor do contrato em reais")
    g.add_argument("--github", metavar="USUARIO", help="conta indicada pelo fornecedor")

    g = p.add_argument_group("coleta")
    g.add_argument("--ativo", action="store_true", help="também visita o site do alvo (HTTP e TLS)")
    g.add_argument("--dns", metavar="SERVIDOR", help="IP ou endereço https:// do resolvedor DNS")
    g.add_argument(
        "--tempo", metavar="S", type=float, default=12, help="espera máxima por resposta"
    )
    g.add_argument(
        "--mostrar-pessoais",
        action="store_true",
        help="não abrevia nomes de pessoas físicas; avalie a base legal (LGPD)",
    )

    g = p.add_argument_group("saída ('-' escreve na tela)")
    g.add_argument("--html", metavar="ARQ", help="relatório para imprimir ou anexar")
    g.add_argument("--md", metavar="ARQ", help="relatório em Markdown")
    g.add_argument("--json", metavar="ARQ", help="dossiê completo, usado por --anterior")
    g.add_argument("--ndjson", metavar="ARQ", help="um evento por linha, para SIEM")
    g.add_argument("--pasta", metavar="DIR", help="grava todos os formatos, um conjunto por alvo")
    g.add_argument("--anterior", metavar="ARQ", help="compara com um dossiê em JSON")
    g.add_argument(
        "--falhar-em",
        metavar="GRAU",
        choices=[s.chave for s in Severidade if s],
        help="sai com código 3 se houver achado: baixa, media, alta ou critica",
    )
    g.add_argument("--detalhes", action="store_true", help="explica também os achados leves")
    g.add_argument("--quieto", action="store_true", help="não mostra o relatório na tela")
    g.add_argument("--sem-cor", action="store_true", help="o mesmo que definir NO_COLOR")

    g = p.add_argument_group("ajuda")
    g.add_argument("-h", "--ajuda", "--help", action="help", help="mostra esta mensagem")
    g.add_argument(
        "--versao", action="version", version=f"b2brecon {__version__}", help="mostra a versão"
    )
    g.add_argument("--regras", action="store_true", help="lista as verificações em Markdown")
    return p


def _valor(texto: str) -> float:
    """Aceita 80000, 80000.50 e o formato brasileiro 80.000,50."""
    limpo = re.sub(r"[R$\s]", "", texto)
    if "," in limpo or re.fullmatch(r"\d{1,3}(\.\d{3})+", limpo):
        limpo = limpo.replace(".", "").replace(",", ".")
    if not re.fullmatch(r"\d{1,13}(\.\d+)?", limpo) or not float(limpo):
        raise argparse.ArgumentTypeError(f"valor inválido: {texto[:30]}")
    return float(limpo)


@dataclass
class Alvo:
    host: str  # vazio quando só há o CNPJ
    cnpj: str | None


class ErroDeUso(Exception):
    pass


def ler_alvo(texto: str, numero: str | None) -> Alvo:
    informado = ler_cnpj(numero) if numero else None
    if cnpj.parece(texto):
        alvo = Alvo("", ler_cnpj(texto))
        if informado not in (None, alvo.cnpj):
            raise ErroDeUso("o alvo e --cnpj são CNPJs diferentes")
        return alvo
    try:
        host = dominio.normalizar(texto)
        dominio.registravel(host)
    except dominio.AlvoInvalido as erro:
        raise ErroDeUso(str(erro)) from None
    return Alvo(host, informado)


def ler_cnpj(texto: str) -> str:
    if cnpj.valido(texto):
        return cnpj.normalizar(texto)
    motivo = "Os dígitos verificadores não conferem."
    if len(cnpj.normalizar(texto)) != 14:
        motivo = "São 14 caracteres, e planilhas costumam apagar o zero do começo."
    raise ErroDeUso(f"CNPJ inválido: {texto[:30]}. {motivo}")


def ler_lista(caminho: str) -> list[Alvo]:
    try:
        linhas = Path(caminho).read_text(encoding="utf-8-sig").splitlines()
    except (OSError, UnicodeDecodeError) as erro:
        raise ErroDeUso(f"não consegui ler {caminho}: {erro}") from None
    alvos: dict[str, Alvo] = {}
    for n, linha in enumerate(linhas, 1):
        campos = [c.strip() for c in re.split(r"[,;\t]", linha.split("#")[0])]
        if not campos[0]:
            continue
        try:
            alvo = ler_alvo(campos[0], campos[1] if len(campos) > 1 else None)
        except ErroDeUso as erro:
            raise ErroDeUso(f"linha {n} de {caminho}: {erro}") from None
        alvos.setdefault(alvo.host or alvo.cnpj or "", alvo)
    if not alvos:
        raise ErroDeUso(f"{caminho} não tem nenhum alvo")
    return list(alvos.values())


def _servidores_dns(texto: str | None) -> tuple[str, ...]:
    if not texto:
        return Resolvedor.PUBLICOS
    if texto.startswith("https://"):
        return (texto,)
    try:
        return (str(ipaddress.ip_address(texto)),)
    except ValueError:
        raise ErroDeUso("--dns aceita um IP ou um endereço https://") from None


def montar_meios(opcoes: argparse.Namespace, alvo: Alvo, agora: datetime) -> Meios:
    fontes = ClienteFontes(opcoes.tempo)
    resolvedor = Resolvedor(fontes, _servidores_dns(opcoes.dns), min(opcoes.tempo, 6))
    contexto = Contexto(
        alvo=alvo.host or cnpj.formatar(alvo.cnpj or ""),
        dominio=dominio.registravel(alvo.host) if alvo.host else "",
        ativo=opcoes.ativo,
        plataforma=dominio.plataforma(alvo.host) if alvo.host else None,
        cnpj=alvo.cnpj,
        fundacao=opcoes.desde,
        contrato=opcoes.contrato,
    )
    return Meios(
        contexto=contexto,
        fontes=fontes,
        dns=resolvedor,
        alvo=ClienteAlvo(resolvedor.enderecos, opcoes.tempo),
        whois=ClienteWhois(opcoes.tempo),
        agora=agora,
        mostrar_pessoais=opcoes.mostrar_pessoais,
        token_transparencia=os.environ.get("PORTAL_TRANSPARENCIA_TOKEN", "").strip(),
        usuario_github=opcoes.github or "",
    )


def gravar(caminho: str, conteudo: str) -> None:
    if caminho == "-":
        sys.stdout.write(conteudo)
        return
    destino = Path(caminho)
    destino.parent.mkdir(parents=True, exist_ok=True)
    # O dossiê fala de terceiros, então só o dono do arquivo pode ler.
    descritor = os.open(destino, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with open(descritor, "w", encoding="utf-8") as arquivo:
        arquivo.write(conteudo)


def _saidas(opcoes: argparse.Namespace, dossie: Dossie) -> dict[str, str]:
    """Formato de saída e onde gravar, juntando as opções avulsas e --pasta."""
    saidas = {f: getattr(opcoes, f) for f in ("html", "md", "json", "ndjson")}
    if opcoes.pasta:
        carimbo = datetime.fromisoformat(dossie.gerado_em).strftime("%Y%m%d-%H%M%S")
        nome = dossie.contexto.alvo.replace("/", "-")  # a barra do CNPJ criaria uma pasta
        base = Path(opcoes.pasta) / f"{nome}_{carimbo}"
        for formato in saidas:
            saidas[formato] = saidas[formato] or f"{base}.{formato}"
    return {f: caminho for f, caminho in saidas.items() if caminho}


def entregar(opcoes: argparse.Namespace, dossie: Dossie, comparacao: Comparacao | None) -> None:
    geradores = {
        "html": pagina.renderizar,
        "md": markdown.renderizar,
        "json": dados.em_json,
        "ndjson": dados.em_ndjson,
    }
    saidas = _saidas(opcoes, dossie)
    if not opcoes.quieto and "-" not in saidas.values():
        cor = sys.stdout.isatty() and not (opcoes.sem_cor or os.environ.get("NO_COLOR"))
        sys.stdout.write(
            terminal.renderizar(
                dossie,
                comparacao,
                cor=cor,
                largura=shutil.get_terminal_size((88, 24)).columns,
                detalhado=opcoes.detalhes,
            )
        )
    for formato, caminho in saidas.items():
        gravar(caminho, geradores[formato](dossie, comparacao))
        if caminho != "-":
            print(f"Gravado: {caminho}", file=sys.stderr)


def _progresso(fonte: Fonte) -> None:
    if fonte.situacao != "pulada":
        sinal = {"ok": "ok", "vazia": "vazio"}.get(fonte.situacao, "falhou")
        print(f"  {fonte.nome}: {sinal}", file=sys.stderr)


def _sem_fontes(dossie: Dossie) -> bool:
    """Avisa quando nada respondeu, e aponta a causa mais comum."""
    consultadas = [f for f in dossie.fontes if f.situacao != "pulada"]
    if any(f.situacao != "erro" for f in consultadas):
        return False
    if all("certificado não verificado" in f.detalhe for f in consultadas):
        print(
            "Este Python não tem certificados raiz. No macOS, rode o arquivo "
            '"Install Certificates.command" da pasta do Python em Aplicativos.',
            file=sys.stderr,
        )
    else:
        print("Nenhuma fonte respondeu. Verifique a internet ou o proxy.", file=sys.stderr)
    return True


def _resumo(dossies: list[Dossie]) -> str:
    """Tabela dos alvos de --lista, do maior risco para o menor."""

    def nome(d: Dossie) -> str:
        c = d.contexto
        # Quem mandou uma lista de CNPJs precisa achar cada um depois que o site aparece.
        return f"{c.alvo} ({cnpj.formatar(c.cnpj)})" if c.dominio and c.cnpj else c.alvo

    ordenados = sorted(dossies, key=lambda d: -d.indice)
    largura = max(len(nome(d)) for d in ordenados)
    linhas = [f"\n{'Fornecedor'.ljust(largura)}  {'Risco'.ljust(12)}  Índice  Cobertura"]
    linhas += [
        f"{nome(d).ljust(largura)}  {d.risco.ljust(12)}  {d.indice:>6}  {d.cobertura:>8}%"
        for d in ordenados
    ]
    return "\n".join(linhas) + "\n"


def executar(opcoes: argparse.Namespace) -> int:
    if opcoes.regras:
        from b2brecon.relatorio.catalogo import renderizar

        sys.stdout.write(renderizar(CATALOGO))
        return SAIU_BEM
    if not (opcoes.alvo or opcoes.lista or opcoes.demo):
        opcoes.alvo = opcoes.cnpj
    if sum(map(bool, (opcoes.alvo, opcoes.lista, opcoes.demo))) != 1:
        raise ErroDeUso("informe um alvo, --lista ou --demo")
    if opcoes.lista and (opcoes.cnpj or opcoes.anterior or opcoes.github):
        raise ErroDeUso("--lista não combina com --cnpj, --github nem --anterior")
    if opcoes.github and not usuario_valido(opcoes.github):
        raise ErroDeUso("usuário do GitHub inválido")
    if opcoes.desde and not 1800 <= opcoes.desde <= datetime.now().year:
        raise ErroDeUso("--desde espera um ano com quatro dígitos")
    if not 1 <= opcoes.tempo <= 120:
        raise ErroDeUso("--tempo aceita de 1 a 120 segundos")

    anterior = None
    if opcoes.anterior:
        try:
            anterior = json.loads(Path(opcoes.anterior).read_text(encoding="utf-8"))
        except (OSError, ValueError) as erro:
            raise ErroDeUso(f"não consegui ler {opcoes.anterior}: {erro}") from None

    agora = datetime.now().astimezone()
    if opcoes.demo:
        from b2brecon import demo

        trabalhos = [demo.montar(opcoes)]
    elif opcoes.lista:
        trabalhos = [montar_meios(opcoes, a, agora) for a in ler_lista(opcoes.lista)]
    else:
        trabalhos = [montar_meios(opcoes, ler_alvo(opcoes.alvo, opcoes.cnpj), agora)]

    avisar = _progresso if sys.stderr.isatty() and not opcoes.quieto else None
    dossies = []
    as_cegas = False
    for meios in trabalhos:
        if avisar:
            print(f"Investigando {meios.contexto.alvo}", file=sys.stderr)
        dossie = investigar(meios, avisar)
        if opcoes.demo:
            dossie = replace(dossie, demonstracao=True)
        try:
            comparacao = comparar(anterior, dossie) if anterior is not None else None
        except ComparacaoInvalida as erro:
            raise ErroDeUso(f"--anterior: {erro}") from None
        entregar(opcoes, dossie, comparacao)
        as_cegas |= _sem_fontes(dossie)
        dossies.append(dossie)
    if opcoes.lista and not opcoes.quieto:
        sys.stdout.write(_resumo(dossies))

    if opcoes.falhar_em:
        limite = next(s for s in Severidade if s.chave == opcoes.falhar_em)
        if any(v.severidade >= limite for d in dossies for v in d.achados):
            return LIMITE_ATINGIDO
    return ERRO if as_cegas else SAIU_BEM


def main(argumentos: list[str] | None = None) -> int:
    for fluxo in (sys.stdout, sys.stderr):
        # Terminal sem UTF-8 (comum no Windows) troca o caractere em vez de quebrar.
        if isinstance(fluxo, io.TextIOWrapper):
            fluxo.reconfigure(errors="replace")
    analisador = criar_analisador()
    opcoes = analisador.parse_args(argumentos)
    try:
        return executar(opcoes)
    except ErroDeUso as erro:
        print(f"b2brecon: {erro}", file=sys.stderr)
        return USO
    except BrokenPipeError:
        # O leitor fechou antes, como em `b2brecon ... | head`.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return SAIU_BEM
    except OSError as erro:
        print(f"b2brecon: {erro}", file=sys.stderr)
        return ERRO
    except KeyboardInterrupt:
        print("\nInterrompido.", file=sys.stderr)
        return 130
