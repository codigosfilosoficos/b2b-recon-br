"""Orquestra a coleta: roda em paralelo o que pode e isola a falha de cada fonte."""

from __future__ import annotations

import time
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Callable, TypeVar

from b2brecon import ESQUEMA, __version__, regras, risco
from b2brecon.coleta import (
    Meios,
    correio,
    empresa,
    github,
    infra,
    procura,
    registro,
    superficie,
    web,
)
from b2brecon.modelo import Dossie, Fatos, Fonte
from b2brecon.rede import ErroFonte, NaoEncontrado
from b2brecon.texto import data_br, limpar

T = TypeVar("T")
Aviso = Callable[[Fonte], None]


class Coleta:
    """Executa cada fonte, mede o tempo e registra o que aconteceu com ela."""

    def __init__(self, meios: Meios, avisar: Aviso | None = None) -> None:
        self.meios = meios
        self.fontes: list[Fonte] = []
        self._avisar = avisar or (lambda fonte: None)

    def _registrar(self, fonte: Fonte) -> None:
        self.fontes.append(fonte)
        self._avisar(fonte)

    def pular(self, nome: str, motivo: str) -> None:
        self._registrar(Fonte(nome, "pulada", motivo))

    def rodar(
        self,
        nome: str,
        tarefa: Callable[[], T],
        *,
        contato_alvo: bool = False,
        detalhar: Callable[[T], str] = lambda _: "",
    ) -> T | None:
        inicio = time.monotonic()

        def fonte(situacao: str, detalhe: str) -> Fonte:
            ms = round(1000 * (time.monotonic() - inicio))
            return Fonte(nome, situacao, limpar(detalhe, 300), ms, contato_alvo)

        try:
            resultado = tarefa()
        except NaoEncontrado as erro:
            self._registrar(fonte("vazia", str(erro)))
            return None
        except ErroFonte as erro:
            self._registrar(fonte("erro", str(erro)))
            return None
        except Exception as erro:
            # Uma resposta em formato inesperado derruba a fonte, nunca o dossiê inteiro.
            self._registrar(fonte("erro", f"formato inesperado ({type(erro).__name__}: {erro})"))
            return None
        self._registrar(fonte("ok", detalhar(resultado)))
        return resultado


def _site(coleta: Coleta, fatos: Fatos) -> None:
    """Tudo o que se descobre a partir do domínio."""
    meios = coleta.meios
    contexto = meios.contexto
    with ThreadPoolExecutor(8) as grupo:
        # Nada aqui depende de outra fonte.
        dns = grupo.submit(coleta.rodar, "DNS", lambda: infra.coletar_dns(meios))
        historico = grupo.submit(
            coleta.rodar,
            "Wayback Machine",
            lambda: web.coletar_historico(meios),
            detalhar=lambda r: "" if r[1] else "nenhuma cópia da página inicial",
        )
        reg: Future[object] | None = None
        email = nomes = None
        if contexto.plataforma:
            motivo = f"o domínio é da plataforma {contexto.plataforma}"
            coleta.pular("Registro do domínio", motivo)
            coleta.pular("Certificados públicos", motivo)
            coleta.pular("E-mail (SPF, DKIM, DMARC)", motivo)
        else:
            reg = grupo.submit(
                coleta.rodar,
                "Registro do domínio",
                lambda: registro.coletar(meios),
                detalhar=lambda r: r.origem,
            )
            nomes = grupo.submit(
                coleta.rodar,
                "Certificados públicos",
                lambda: superficie.coletar(meios),
                detalhar=_resumir_superficie,
            )
            email = grupo.submit(
                coleta.rodar, "E-mail (SPF, DKIM, DMARC)", lambda: correio.coletar(meios)
            )
        site = None
        if contexto.ativo:
            site = grupo.submit(
                coleta.rodar, "Site do alvo", lambda: web.coletar(meios), contato_alvo=True
            )
        else:
            coleta.pular("Site do alvo", "modo passivo; use --ativo")
        if meios.usuario_github:
            conta = grupo.submit(coleta.rodar, "GitHub", lambda: github.coletar(meios))
            fatos.github = conta.result()

        fatos.dns = dns.result()
        fatos.registro = reg.result() if reg else None  # type: ignore[assignment]
        fatos.email = email.result() if email else None
        captura = historico.result()
        if captura:
            fatos.historico = captura[0]
        achados = nomes.result() if nomes else None
        if achados:
            fatos.superficie = achados[0]

        # O CNPJ exibido pelo site vem da visita ou, no modo passivo, da cópia arquivada.
        if site:
            visita = site.result()
            if visita:
                fatos.web, fatos.cnpjs_no_site = visita
                fatos.origem_cnpjs = f"visita em {data_br(meios.agora.date().isoformat())}"
        elif captura and captura[1]:
            ultima = captura[1]
            fatos.cnpjs_no_site = coleta.rodar(
                "Página arquivada", lambda: web.cnpjs_arquivados(meios, ultima)
            )
            if fatos.historico:
                fatos.origem_cnpjs = f"cópia de {data_br(fatos.historico.ultima_captura)}"


def investigar(meios: Meios, avisar: Aviso | None = None) -> Dossie:
    fatos = Fatos()
    coleta = Coleta(meios, avisar)
    if not meios.contexto.dominio:
        # Só veio o CNPJ: primeiro a empresa, depois o site dela.
        _empresa(coleta, fatos)
        _achar_site(coleta, fatos)
    contexto = coleta.meios.contexto
    if contexto.dominio:
        _site(coleta, fatos)
        if not fatos.cnpj_consultado:
            _empresa(coleta, fatos)
        _rede(coleta, fatos)
    elif meios.usuario_github:
        fatos.github = coleta.rodar("GitHub", lambda: github.coletar(meios))

    verificacoes = regras.avaliar(fatos, contexto, meios.agora)
    return Dossie(
        versao=__version__,
        esquema=ESQUEMA,
        gerado_em=meios.agora.isoformat(timespec="seconds"),
        contexto=contexto,
        fatos=fatos,
        verificacoes=verificacoes,
        fontes=sorted(coleta.fontes, key=lambda f: (f.situacao == "pulada", f.nome)),
        linha_do_tempo=risco.linha_do_tempo(fatos, meios.agora),
        indice=risco.indice(verificacoes),
        nivel=risco.nivel(verificacoes),
        cobertura=risco.cobertura(verificacoes),
    )


def _resumir_superficie(resultado: tuple[object, list[str]]) -> str:
    dados, avisos = resultado
    fontes = ", ".join(getattr(dados, "fontes", []))
    return f"{fontes}. Sem resposta: {'; '.join(avisos)}" if avisos else fontes


def _achar_site(coleta: Coleta, fatos: Fatos) -> None:
    meios, numero = coleta.meios, fatos.cnpj_consultado
    if not numero or fatos.empresa_inexistente:
        return
    achado = coleta.rodar(
        "Busca do site pelo CNPJ",
        lambda: procura.coletar(meios, numero, fatos.empresa),
        detalhar=lambda r: f"{r[0]}, {r[1]}",
    )
    if achado:
        coleta.meios = meios.com_site(achado[0])


def _empresa(coleta: Coleta, fatos: Fatos) -> None:
    """Usa o CNPJ informado; sem ele, o do titular do domínio; por último, o do site."""
    meios = coleta.meios
    numero, origem = meios.contexto.cnpj, "informado"
    if not numero and fatos.registro:
        numero, origem = fatos.registro.titular_cnpj, "do titular do domínio"
    if not numero and fatos.cnpjs_no_site and len(fatos.cnpjs_no_site) == 1:
        numero, origem = fatos.cnpjs_no_site[0], "mostrado no site"
    if not numero:
        coleta.pular("Receita Federal", "nenhum CNPJ descoberto; informe com --cnpj")
        return
    cnpj = fatos.cnpj_consultado = numero

    def consultar() -> object:
        try:
            return empresa.coletar(meios, cnpj)
        except NaoEncontrado:
            fatos.empresa_inexistente = True
            raise

    fatos.empresa = coleta.rodar(  # type: ignore[assignment]
        "Receita Federal", consultar, detalhar=lambda _: f"CNPJ {origem}"
    )
    sancoes = coleta.rodar(
        "Sanções (CEIS e CNEP)",
        lambda: empresa.coletar_sancoes(meios, cnpj),
        detalhar=lambda r: r[1],
    )
    fatos.sancoes = sancoes[0] if sancoes else None


MAX_IPS = 60


def _rede(coleta: Coleta, fatos: Fatos) -> None:
    enderecos: list[str] = []
    if fatos.dns:
        enderecos += fatos.dns.ipv4 + fatos.dns.ipv6
    spf = fatos.email.spf if fatos.email else None
    if spf:
        # Só redes pequenas: um /24 no SPF é de provedor, não o servidor do fornecedor.
        enderecos += [r.split("/")[0] for r in spf.redes if _rede_pequena(r)]
    if fatos.superficie:
        enderecos += [ip for s in fatos.superficie.ativos if not s.cname for ip in s.ips]
    if enderecos:
        unicos = list(dict.fromkeys(enderecos))[:MAX_IPS]
        fatos.ips = (
            coleta.rodar(
                "Dono dos IPs (Team Cymru)", lambda: infra.coletar_ips(coleta.meios, unicos)
            )
            or []
        )
    if fatos.email:
        fatos.quartas_partes = infra.quartas_partes(
            coleta.meios, spf.inclui if spf else [], fatos.email.provedor
        )


def _rede_pequena(rede: str) -> bool:
    prefixo = int(rede.rsplit("/", 1)[1])
    return prefixo >= (120 if ":" in rede else 29)
