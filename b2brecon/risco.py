"""Índice de risco, cobertura e linha do tempo.

O índice é uma forma de ordenar fornecedores, não uma medida científica. Cada falha
ocupa uma fração do espaço que ainda resta até 100. Assim, dez achados pequenos não
somam mais que um grave, e o total nunca passa do limite.
"""

from __future__ import annotations

from datetime import datetime

from b2brecon.modelo import Evento, Fatos, Severidade, Situacao, Verificacao

PESOS = {
    Severidade.INFO: 0.0,
    Severidade.BAIXA: 0.02,
    Severidade.MEDIA: 0.10,
    Severidade.ALTA: 0.25,
    Severidade.CRITICA: 0.60,
}
PESO_INDICIO = 0.5  # indício vale metade de um fato comprovado
COBERTURA_MINIMA = 60


def indice(verificacoes: list[Verificacao]) -> int:
    livre = 1.0
    for v in verificacoes:
        if v.situacao is Situacao.FALHA:
            livre *= 1 - PESOS[v.severidade] * (PESO_INDICIO if v.indicio else 1)
    return round(100 * (1 - livre))


def cobertura(verificacoes: list[Verificacao]) -> int:
    """Quanto do que se aplicava ao alvo teve resposta."""
    conclusivas = sum(v.situacao in (Situacao.OK, Situacao.FALHA) for v in verificacoes)
    duvidosas = sum(v.situacao is Situacao.INCONCLUSIVA for v in verificacoes)
    total = conclusivas + duvidosas
    return round(100 * conclusivas / total) if total else 0


def nivel(verificacoes: list[Verificacao]) -> str:
    """Resume em uma palavra. Só diz "baixo" quando sabe quem é a empresa e viu o bastante."""
    provada = any(
        v.situacao is Situacao.FALHA and v.severidade is Severidade.CRITICA and not v.indicio
        for v in verificacoes
    )
    valor = indice(verificacoes)
    if provada or valor >= 65:
        return "critico"
    if valor >= 40:
        return "alto"
    if valor >= 15:
        return "moderado"
    empresa_ativa = any(v.id == "EMP-01" and v.situacao is Situacao.OK for v in verificacoes)
    viu_o_bastante = cobertura(verificacoes) >= COBERTURA_MINIMA
    return "baixo" if empresa_ativa and viu_o_bastante else "inconclusivo"


def linha_do_tempo(fatos: Fatos, agora: datetime) -> list[Evento]:
    """Datas de fontes independentes, lado a lado: é onde história inventada aparece."""
    datas: list[tuple[str | None, str]] = []
    if fatos.empresa:
        e = fatos.empresa
        datas.append((e.abertura, "CNPJ aberto na Receita"))
        if e.situacao and e.situacao != "ATIVA":
            datas.append((e.situacao_desde, f"CNPJ passa a {e.situacao.lower()}"))
        entradas = [s.entrada for s in e.socios if s.entrada and s.entrada != e.abertura]
        if entradas:
            datas.append((max(entradas), "Última entrada no quadro societário"))
    if fatos.registro:
        datas.append((fatos.registro.criado, "Domínio registrado"))
        datas.append((fatos.registro.expira, "Vencimento do domínio"))
    if fatos.superficie:
        datas.append((fatos.superficie.primeiro_certificado, "Primeiro certificado TLS"))
    if fatos.historico:
        datas.append((fatos.historico.primeira_captura, "Primeira cópia no Wayback Machine"))
    if fatos.web and not fatos.web.tls_erro:
        datas.append((fatos.web.tls_expira, "Vencimento do certificado do site"))
    if fatos.github:
        datas.append((fatos.github.criado, "Conta criada no GitHub"))
        datas.append((fatos.github.ultimo_envio, "Último envio de código no GitHub"))
    hoje = agora.date().isoformat()
    if any(d for d, _ in datas):
        datas.append((hoje, "Este dossiê"))
    return [Evento(d, texto, d > hoje) for d, texto in sorted((d, t) for d, t in datas if d)]
