"""Base das regras: tipos de resultado, catálogo e avaliação.

Cada regra é uma função pura: recebe os fatos e devolve um resultado. Três cuidados
valem para todas:

* fonte que não respondeu gera "inconclusiva", nunca "ok" e nunca "falha";
* o que é sugestão, e não prova, sai marcado como indício e pesa metade;
* toda falha vem com uma pergunta que dá para levar ao fornecedor.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Callable

from b2brecon.coleta import dias_desde
from b2brecon.modelo import Contexto, Fatos, Severidade, Situacao, Verificacao

INFO, BAIXA, MEDIA, ALTA, CRITICA = Severidade

DOMINIO = "Registro do domínio"
EMPRESA = "Empresa"
EMAIL = "E-mail"
REDE = "DNS e superfície"
SITE = "Site"
CRUZAMENTO = "Cruzamentos"

SEM_SITE = "Falta o site da empresa para verificar domínio, e-mail e DNS."


@dataclass(frozen=True)
class Resultado:
    situacao: Situacao
    evidencia: str
    severidade: Severidade = INFO
    indicio: bool = False


def ok(evidencia: str) -> Resultado:
    return Resultado(Situacao.OK, evidencia)


def falha(severidade: Severidade, evidencia: str, indicio: bool = False) -> Resultado:
    return Resultado(Situacao.FALHA, evidencia, severidade, indicio)


def inconclusiva(motivo: str) -> Resultado:
    return Resultado(Situacao.INCONCLUSIVA, motivo)


def pulada(motivo: str) -> Resultado:
    return Resultado(Situacao.PULADA, motivo)


def nao_se_aplica(motivo: str) -> Resultado:
    return Resultado(Situacao.NAO_SE_APLICA, motivo)


@dataclass(frozen=True)
class Caso:
    """O que uma regra recebe para decidir."""

    fatos: Fatos
    contexto: Contexto
    agora: datetime

    def dias(self, iso: str | None) -> int | None:
        return dias_desde(iso, self.agora)


Avaliador = Callable[[Caso], Resultado]


@dataclass(frozen=True)
class Regra:
    id: str
    area: str
    titulo: str  # o que se espera: "CNPJ ativo"
    problema: str  # o que aparece quando falha: "CNPJ irregular"
    severidades: str
    impacto: str
    recomendacao: str
    pergunta: str
    referencia: str
    avaliar: Avaliador


CATALOGO: list[Regra] = []


def regra(
    id: str,
    area: str,
    titulo: str,
    *,
    problema: str,
    severidades: str,
    impacto: str,
    recomendacao: str = "",
    pergunta: str = "",
    referencia: str = "",
) -> Callable[[Avaliador], Avaliador]:
    def registrar(funcao: Avaliador) -> Avaliador:
        CATALOGO.append(
            Regra(
                id=id,
                area=area,
                titulo=titulo,
                problema=problema,
                severidades=severidades,
                impacto=impacto,
                recomendacao=recomendacao,
                pergunta=pergunta,
                referencia=referencia,
                avaliar=funcao,
            )
        )
        return funcao

    return registrar


def avaliar(fatos: Fatos, contexto: Contexto, agora: datetime) -> list[Verificacao]:
    caso = Caso(fatos, contexto, agora)
    saida = []
    for r in CATALOGO:
        if contexto.dominio or r.area in (EMPRESA, CRUZAMENTO):
            resultado = r.avaliar(caso)
        else:
            resultado = inconclusiva(SEM_SITE)
        saida.append(
            Verificacao(
                id=r.id,
                area=r.area,
                titulo=r.problema if resultado.situacao is Situacao.FALHA else r.titulo,
                situacao=resultado.situacao,
                evidencia=resultado.evidencia,
                severidade=resultado.severidade,
                indicio=resultado.indicio,
                impacto=r.impacto,
                recomendacao=r.recomendacao,
                pergunta=r.pergunta,
                referencia=r.referencia,
            )
        )
    return saida
