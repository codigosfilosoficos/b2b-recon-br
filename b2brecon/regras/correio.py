"""Regras sobre autenticação de e-mail."""

from __future__ import annotations

from typing import Callable

from b2brecon.modelo import DMARC, Email, Severidade
from b2brecon.regras.base import (
    ALTA,
    BAIXA,
    EMAIL,
    INFO,
    MEDIA,
    Avaliador,
    Caso,
    Resultado,
    falha,
    inconclusiva,
    nao_se_aplica,
    ok,
    regra,
)
from b2brecon.texto import enumerar


def _recebe_email(caso: Caso) -> bool:
    # Na dúvida, presume que sim: é o caso mais comum e o mais arriscado.
    return caso.fatos.dns is None or bool(caso.fatos.dns.mx)


def _com_email(funcao: Callable[[Caso, Email], Resultado]) -> Avaliador:
    def avaliador(caso: Caso) -> Resultado:
        if caso.contexto.plataforma:
            return nao_se_aplica(f"O domínio pertence à plataforma {caso.contexto.plataforma}.")
        if caso.fatos.dns and not caso.fatos.dns.existe:
            return nao_se_aplica("O domínio não existe no DNS.")
        if caso.fatos.email is None:
            return inconclusiva("As consultas DNS de e-mail falharam.")
        return funcao(caso, caso.fatos.email)

    return avaliador


@regra(
    "EML-01",
    EMAIL,
    "SPF publicado e válido",
    problema="SPF ausente ou inválido",
    severidades="média (com e-mail ativo), baixa (sem)",
    impacto="O SPF lista quem pode enviar e-mail em nome do domínio. Ausente ou inválido, o "
    "destinatário não tem como conferir.",
    recomendacao="Publique um único registro SPF, com até 10 consultas DNS.",
    pergunta="Quais serviços enviam e-mail em nome do domínio? O SPF pode ser corrigido?",
    referencia="RFC 7208",
)
@_com_email
def _spf(caso: Caso, email: Email) -> Resultado:
    spf = email.spf
    if spf is None:
        return inconclusiva("A consulta do SPF falhou.")
    if not spf.registros:
        return falha(MEDIA if _recebe_email(caso) else BAIXA, "O domínio não publica SPF.")
    if spf.erros:
        return falha(MEDIA, f"SPF com erro: {enumerar(spf.erros, 3)}.")
    if not spf.completo:
        return inconclusiva("Parte dos registros citados pelo SPF não respondeu.")
    return ok(f"Publicado, com {spf.consultas} de 10 consultas DNS permitidas.")


@regra(
    "EML-02",
    EMAIL,
    "SPF restritivo",
    problema="SPF aceita qualquer servidor",
    severidades="alta (+all), média (neutro ou sem all)",
    impacto="Um SPF permissivo autoriza qualquer servidor do mundo a enviar e-mail como se "
    "fosse o fornecedor.",
    recomendacao="Termine o registro com -all ou ~all.",
    pergunta="Por que o SPF aceita qualquer servidor de envio?",
    referencia="RFC 7208, seção 5.1",
)
@_com_email
def _spf_politica(caso: Caso, email: Email) -> Resultado:
    spf = email.spf
    if spf is None:
        return inconclusiva("A consulta do SPF falhou.")
    if len(spf.registros) != 1:
        return nao_se_aplica("Não há um SPF válido para avaliar.")
    if spf.politica == "+":
        return falha(ALTA, "Termina em +all, que autoriza qualquer servidor.")
    if spf.politica == "?":
        return falha(MEDIA, "Termina em ?all, que não recusa ninguém.")
    if spf.politica is None:
        if not spf.completo:
            return inconclusiva("O registro apontado pelo SPF não respondeu.")
        return falha(MEDIA, "Não termina em all, então não recusa ninguém.")
    if spf.politica == "~":
        return ok("Termina em ~all: marca como suspeito quem não está na lista.")
    return ok("Termina em -all: recusa quem não está na lista.")


def _spf_segura(email: Email) -> bool:
    return email.spf is None or (not email.spf.erros and email.spf.politica in ("-", "~"))


@regra(
    "EML-03",
    EMAIL,
    "DMARC bloqueia falsificação",
    problema="E-mail do fornecedor pode ser falsificado",
    severidades="alta (sem DMARC e com SPF fraco), média, baixa (domínio sem e-mail)",
    impacto="Sem DMARC em quarantine ou reject, um golpista envia boleto ou troca de conta "
    "bancária com o endereço exato do fornecedor.",
    recomendacao="Publique DMARC com relatórios e avance de none para quarantine e reject. Do "
    "seu lado, confirme por telefone qualquer mudança de dados bancários.",
    pergunta="Como vocês impedem que alguém envie boletos falsos usando o domínio de vocês? "
    "Quando o DMARC passa a bloquear?",
    referencia="RFC 9989; ATT&CK T1656",
)
@_com_email
def _dmarc(caso: Caso, email: Email) -> Resultado:
    dmarc = email.dmarc
    if dmarc is None:
        return inconclusiva("A consulta do DMARC falhou.")
    sem_envio = not _recebe_email(caso) and email.spf is not None and email.spf.politica == "-"
    severidade = BAIXA if sem_envio else MEDIA if _spf_segura(email) else ALTA
    if not dmarc.registro:
        if dmarc.repetido:
            return falha(severidade, "Há mais de um registro DMARC, e a norma manda ignorar todos.")
        return falha(severidade, "O domínio não publica DMARC.")
    if dmarc.efetiva == "none":
        if dmarc.teste:
            return falha(severidade, "DMARC em modo de teste (t=y), que na prática não bloqueia.")
        return falha(severidade, "DMARC em p=none: apenas monitora, não bloqueia nada.")
    return ok(f"Política {dmarc.efetiva}{_herdada(dmarc, caso)}.")


def _herdada(dmarc: DMARC, caso: Caso) -> str:
    if dmarc.encontrado_em and dmarc.encontrado_em != caso.contexto.dominio:
        return f", herdada de {dmarc.encontrado_em}"
    return ""


@regra(
    "EML-04",
    EMAIL,
    "DMARC completo",
    problema="DMARC com brechas",
    severidades="média (subdomínios de fora), baixa (sem relatórios), informativa (pct)",
    impacto="Subdomínio sem política continua falsificável, e sem relatórios ninguém fica "
    "sabendo dos abusos.",
    recomendacao="Use sp=reject e um endereço em rua= para receber os relatórios.",
    pergunta="Quem acompanha os relatórios de DMARC? Os subdomínios também estão protegidos?",
    referencia="RFC 9989, seção 4.7; RFC 9990",
)
@_com_email
def _dmarc_completo(caso: Caso, email: Email) -> Resultado:
    dmarc = email.dmarc
    if dmarc is None:
        return inconclusiva("A consulta do DMARC falhou.")
    if not dmarc.registro:
        return nao_se_aplica("Não há DMARC para avaliar.")
    problemas: list[tuple[Severidade, str]] = []
    if dmarc.politica != "none" and dmarc.subdominios == "none":
        problemas.append((MEDIA, "sp=none deixa os subdomínios de fora"))
    if not dmarc.relatorios:
        problemas.append((BAIXA, "sem rua=, ninguém recebe relatórios"))
    if dmarc.pct < 100:
        problemas.append((INFO, f"pct={dmarc.pct} saiu do padrão e pode ser ignorado"))
    if problemas:
        texto = "; ".join(t for _, t in problemas)
        return falha(max(s for s, _ in problemas), texto[0].upper() + texto[1:] + ".")
    return ok("Cobre os subdomínios e recebe relatórios.")


@regra(
    "EML-05",
    EMAIL,
    "DKIM com chave forte",
    problema="Chave DKIM curta",
    severidades="alta (menos de 1024 bits), baixa (menos de 2048)",
    impacto="Quem fatorar a chave assina mensagens como o fornecedor. Com 512 bits isso já é "
    "barato; 1024 é o mínimo aceito, não o recomendado.",
    recomendacao="Troque por uma chave RSA de 2048 bits.",
    pergunta="Quando a chave DKIM foi trocada pela última vez?",
    referencia="RFC 8301",
)
@_com_email
def _dkim(caso: Caso, email: Email) -> Resultado:
    if not email.dkim:
        return inconclusiva(
            "Nenhum seletor comum respondeu. Isso não prova a falta de DKIM: o seletor pode ter "
            "outro nome."
        )
    fraca = min(email.dkim, key=lambda c: 4096 if c.algoritmo == "ed25519" else c.bits)
    if fraca.algoritmo != "ed25519" and fraca.bits < 2048:
        severidade = ALTA if fraca.bits < 1024 else BAIXA
        return falha(severidade, f"Seletor {fraca.seletor} usa RSA de {fraca.bits} bits.")
    chaves = [f"{c.seletor} ({c.algoritmo}, {c.bits} bits)" for c in email.dkim]
    return ok(f"Chaves encontradas: {enumerar(chaves, 4)}.")


@regra(
    "EML-06",
    EMAIL,
    "Entrega de e-mail cifrada",
    problema="Entrega de e-mail sem exigência de cifra",
    severidades="informativa",
    impacto="Sem MTA-STS, quem controla a rede no caminho pode forçar o envio de e-mails sem "
    "cifra.",
    recomendacao="Publique MTA-STS e TLS-RPT.",
    referencia="RFC 8461; RFC 8460",
)
@_com_email
def _mta_sts(caso: Caso, email: Email) -> Resultado:
    if not _recebe_email(caso):
        return nao_se_aplica("O domínio não recebe e-mail.")
    if email.mta_sts is None:
        return inconclusiva("A consulta do MTA-STS falhou.")
    if email.mta_sts:
        return ok("MTA-STS publicado.")
    return falha(INFO, "O domínio não publica MTA-STS.")
