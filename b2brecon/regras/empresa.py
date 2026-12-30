"""Regras sobre o cadastro da empresa e as sanções públicas."""

from __future__ import annotations

import re

from b2brecon import cnpj
from b2brecon.regras.base import (
    ALTA,
    BAIXA,
    CRITICA,
    EMPRESA,
    INFO,
    MEDIA,
    SEM_SITE,
    Caso,
    Resultado,
    falha,
    inconclusiva,
    nao_se_aplica,
    ok,
    pulada,
    regra,
)
from b2brecon.texto import data_br, dinheiro, duracao, enumerar

_SEM_CNPJ = "Sem CNPJ para consultar. Informe com --cnpj."


def _motivo_sem_empresa(caso: Caso) -> Resultado:
    if caso.fatos.empresa_inexistente:
        return inconclusiva("O CNPJ não consta na base aberta da Receita.")
    if caso.fatos.cnpj_consultado:
        return inconclusiva("A consulta à Receita falhou.")
    return inconclusiva(_SEM_CNPJ)


@regra(
    "EMP-01",
    EMPRESA,
    "CNPJ ativo",
    problema="CNPJ irregular ou não localizado",
    severidades="crítica (baixada, inapta ou nula), alta (suspensa), média (não localizada)",
    impacto="Empresa baixada, inapta ou nula não pode emitir nota fiscal eletrônica. Nota de "
    "empresa baixada ou inapta também não abate imposto, a não ser que você prove o pagamento e "
    "a entrega.",
    recomendacao="Confirme no comprovante de inscrição emitido no site da Receita.",
    pergunta="Qual a situação atual do CNPJ? Pode enviar o comprovante de inscrição emitido hoje?",
    referencia="IN RFB 2.119/2022, arts. 49 e 51",
)
def _situacao(caso: Caso) -> Resultado:
    empresa = caso.fatos.empresa
    if caso.fatos.empresa_inexistente:
        return falha(
            MEDIA,
            "O CNPJ não consta na base aberta da Receita, que é atualizada todo mês. Pode ser "
            "uma empresa muito nova.",
            indicio=True,
        )
    if empresa is None:
        return _motivo_sem_empresa(caso)
    desde = f" desde {data_br(empresa.situacao_desde)}" if empresa.situacao_desde else ""
    if empresa.situacao == "ATIVA":
        return ok(f"Situação cadastral ativa{desde}.")
    motivo = f" ({empresa.situacao_motivo.lower()})" if empresa.situacao_motivo else ""
    evidencia = f"Situação cadastral {empresa.situacao.lower()}{desde}{motivo}."
    if empresa.situacao in ("BAIXADA", "INAPTA", "NULA"):
        return falha(CRITICA, evidencia)
    if empresa.situacao == "SUSPENSA":
        return falha(ALTA, evidencia)
    return inconclusiva(f"Situação cadastral não reconhecida: {empresa.situacao or 'vazia'}.")


@regra(
    "EMP-02",
    EMPRESA,
    "Tempo de empresa",
    problema="Empresa recente",
    severidades="média (menos de 180 dias), baixa (365)",
    impacto="Empresa recente tem pouco histórico fiscal, judicial e de crédito para avaliar.",
    recomendacao="Reduza a exposição inicial: entregas menores e pagamento por etapa concluída.",
    pergunta="Os sócios já atuaram no setor com outra empresa? Há clientes que possam dar "
    "referência?",
)
def _tempo_empresa(caso: Caso) -> Resultado:
    empresa = caso.fatos.empresa
    if empresa is None:
        return _motivo_sem_empresa(caso)
    dias = caso.dias(empresa.abertura)
    if dias is None:
        return inconclusiva("A Receita não informou a data de abertura.")
    evidencia = f"CNPJ aberto em {data_br(empresa.abertura)}, há {duracao(dias)}."
    if dias < 365:
        return falha(MEDIA if dias < 180 else BAIXA, evidencia)
    return ok(evidencia)


_INSOLVENCIA = re.compile(
    r"RECUPERA[CÇ][AÃ]O (?:EXTRA)?JUDICIAL|FALID[OA]|FAL[EÊ]NCIA|LIQUIDA[CÇ][AÃ]O|INTERVEN[CÇ][AÃ]O"
)


@regra(
    "EMP-03",
    EMPRESA,
    "Sem insolvência declarada",
    problema="Empresa em insolvência",
    severidades="alta",
    impacto="Em recuperação ou falência, adiantamentos viram crédito a receber em uma fila, e "
    "a entrega pode parar.",
    recomendacao="Evite adiantamento e consulte o administrador judicial antes de assinar.",
    pergunta="O contrato está previsto no plano de recuperação? Quem é o administrador judicial?",
    referencia="Lei 11.101/2005",
)
def _insolvencia(caso: Caso) -> Resultado:
    empresa = caso.fatos.empresa
    if empresa is None:
        return _motivo_sem_empresa(caso)
    achado = _INSOLVENCIA.search(f"{empresa.situacao_especial} {empresa.razao_social}".upper())
    if achado:
        return falha(ALTA, f"O cadastro da Receita indica {achado.group(0).lower()}.")
    return ok("Nenhuma situação especial no cadastro da Receita.")


@regra(
    "EMP-04",
    EMPRESA,
    "Quadro societário estável",
    problema="Entrada recente de sócio",
    severidades="baixa",
    impacto="Troca recente de sócios pode ser rotina, mas também aparece em empresas compradas "
    "só para aproveitar um CNPJ antigo.",
    recomendacao="Peça a última alteração do contrato social.",
    pergunta="O que motivou a entrada recente de sócios? Pode enviar a última alteração "
    "contratual?",
)
def _societario(caso: Caso) -> Resultado:
    empresa = caso.fatos.empresa
    if empresa is None:
        return _motivo_sem_empresa(caso)
    entradas = [d for d in (caso.dias(s.entrada) for s in empresa.socios) if d is not None]
    if not entradas:
        return nao_se_aplica("A empresa não tem quadro de sócios publicado.")
    recentes = [d for d in entradas if 0 <= d <= 90]
    aberta = caso.dias(empresa.abertura)
    if recentes and (aberta is None or aberta > 120):
        quantas = "Uma entrada" if len(recentes) == 1 else f"{len(recentes)} entradas"
        return falha(BAIXA, f"{quantas} no quadro societário nos últimos 90 dias.")
    return ok("Nenhuma entrada no quadro societário nos últimos 90 dias.")


@regra(
    "EMP-05",
    EMPRESA,
    "Capital compatível com o contrato",
    problema="Capital baixo para o contrato",
    severidades="média (menos de 1% do contrato), baixa (menos de 10%), como indício",
    impacto="O capital social é declarado pela própria empresa e não prova caixa. Muito abaixo "
    "do contrato, sugere pouco patrimônio para cobrir um prejuízo.",
    recomendacao="Negocie garantia, seguro ou pagamento por etapa.",
    pergunta="Que garantia a empresa oferece para um contrato deste valor?",
)
def _capital(caso: Caso) -> Resultado:
    empresa, contrato = caso.fatos.empresa, caso.contexto.contrato
    if empresa is None:
        return _motivo_sem_empresa(caso)
    if not empresa.tem_capital:
        return nao_se_aplica(f"Natureza jurídica sem capital social: {empresa.natureza}.")
    if empresa.capital is None:
        return inconclusiva("A Receita não informou o capital social.")
    capital = dinheiro(empresa.capital)
    if not contrato:
        return pulada(f"Informe --contrato para comparar com o capital social de {capital}.")
    proporcao = empresa.capital / contrato
    evidencia = f"Capital social de {capital} para um contrato de {dinheiro(contrato)}."
    if proporcao < 0.1:
        return falha(MEDIA if proporcao < 0.01 else BAIXA, evidencia, indicio=True)
    return ok(evidencia)


@regra(
    "EMP-06",
    EMPRESA,
    "Sem sanção pública",
    problema="Empresa com sanção pública",
    severidades="crítica (vigente), baixa (encerrada)",
    impacto="Empresa no CEIS ou no CNEP foi punida por fraude, corrupção ou descumprimento de "
    "contrato público.",
    recomendacao="Leia o processo no Portal da Transparência antes de decidir.",
    pergunta="Qual foi o motivo da sanção e o que mudou na empresa depois dela?",
    referencia="Lei 12.846/2013; Lei 14.133/2021",
)
def _sancoes(caso: Caso) -> Resultado:
    sancoes = caso.fatos.sancoes
    if sancoes is None:
        consultado = caso.fatos.cnpj_consultado
        return inconclusiva("A consulta de sanções falhou." if consultado else _SEM_CNPJ)
    hoje = caso.agora.date().isoformat()
    vigentes = [s for s in sancoes if s.fim is None or s.fim >= hoje]
    if vigentes:
        lista = [
            f"{s.tipo or 'sanção'} ({s.cadastro}, {s.orgao or 'órgão não informado'})"
            for s in vigentes
        ]
        return falha(CRITICA, f"Sanção vigente: {enumerar(lista, 3)}.")
    if sancoes:
        lista = [
            f"{s.tipo or 'sanção'} ({s.cadastro}, até {data_br(s.fim)})"
            for s in sorted(sancoes, key=lambda s: s.fim or "", reverse=True)
        ]
        return falha(BAIXA, f"Sanção já encerrada: {enumerar(lista, 3)}.")
    return ok("Nada consta no CEIS nem no CNEP para este CNPJ.")


def site_nao_lido(caso: Caso) -> Resultado:
    """Por que não se sabe o que a página inicial mostra."""
    historico = caso.fatos.historico
    if not caso.contexto.dominio:
        return inconclusiva(SEM_SITE)
    if caso.contexto.ativo:
        return inconclusiva(
            "Não foi possível ler o texto da página inicial. Ela pode depender de JavaScript."
        )
    if historico and not historico.ultima_captura:
        return pulada("Sem cópia do site no Wayback Machine. Use --ativo para ler o original.")
    return inconclusiva("Não foi possível ler a cópia do site no Wayback Machine.")


@regra(
    "EMP-07",
    EMPRESA,
    "CNPJ à vista no site",
    problema="Site não mostra CNPJ",
    severidades="baixa (nenhuma fonte revelou a empresa), informativa",
    impacto="Sem CNPJ, não dá para saber quem responde pelo site. Loja virtual é obrigada a "
    "mostrar; site institucional, não.",
    recomendacao="Peça o CNPJ de quem vai assinar e rode de novo com --cnpj.",
    pergunta="Qual é o CNPJ que vai assinar o contrato e emitir a nota?",
    referencia="Decreto 7.962/2013, art. 2º",
)
def _cnpj_a_vista(caso: Caso) -> Resultado:
    fatos = caso.fatos
    if fatos.cnpjs_no_site is None:
        return site_nao_lido(caso)
    if fatos.cnpjs_no_site:
        exibidos = [cnpj.formatar(c) for c in fatos.cnpjs_no_site]
        return ok(f"A página inicial mostra {enumerar(exibidos, 3)} ({fatos.origem_cnpjs}).")
    evidencia = f"A página inicial não mostra CNPJ ({fatos.origem_cnpjs})."
    if fatos.cnpj_consultado or fatos.registro is None:
        return falha(INFO, evidencia)
    return falha(BAIXA, f"{evidencia} O registro do domínio também não revela a empresa.")
