"""Regras sobre o registro do domínio."""

from __future__ import annotations

from typing import Callable

from b2brecon import cnpj
from b2brecon.modelo import Registro
from b2brecon.regras.base import (
    ALTA,
    BAIXA,
    DOMINIO,
    MEDIA,
    Avaliador,
    Caso,
    Resultado,
    falha,
    inconclusiva,
    nao_se_aplica,
    ok,
    pulada,
    regra,
)
from b2brecon.texto import data_br, duracao, enumerar


def _com_registro(funcao: Callable[[Caso, Registro], Resultado]) -> Avaliador:
    """Trata os dois casos em que não há registro para avaliar."""

    def avaliador(caso: Caso) -> Resultado:
        if caso.contexto.plataforma:
            return nao_se_aplica(f"O domínio pertence à plataforma {caso.contexto.plataforma}.")
        if caso.fatos.registro is None:
            return inconclusiva("O registro do domínio não trouxe dados.")
        return funcao(caso, caso.fatos.registro)

    return avaliador


@regra(
    "DOM-01",
    DOMINIO,
    "Domínio com histórico",
    problema="Domínio recente",
    severidades="alta (menos de 30 dias), média (180), baixa (365)",
    impacto="Falsos fornecedores costumam usar domínios recém-criados. Empresa nova de "
    "verdade também tem domínio novo, então peça outras provas de operação.",
    recomendacao="Confirme a operação por um canal que não dependa do site, como referências "
    "de clientes.",
    pergunta="Desde quando a empresa opera e em qual domínio atendia antes deste?",
)
@_com_registro
def _idade(caso: Caso, registro: Registro) -> Resultado:
    dias = caso.dias(registro.criado)
    if dias is None:
        return inconclusiva("O registro não informou a data de criação.")
    evidencia = f"Criado em {data_br(registro.criado)}, há {duracao(dias)}."
    for limite, severidade in ((30, ALTA), (180, MEDIA), (365, BAIXA)):
        if dias < limite:
            return falha(severidade, evidencia)
    return ok(evidencia)


@regra(
    "DOM-02",
    DOMINIO,
    "Vencimento do domínio",
    problema="Domínio vencido ou perto de vencer",
    severidades="alta (vencido), média (até 30 dias)",
    impacto="Se o domínio vencer, site e e-mail param, e outra pessoa pode registrá-lo e "
    "receber as mensagens destinadas ao fornecedor.",
    recomendacao="Peça a renovação por vários anos e a renovação automática.",
    pergunta="A renovação do domínio é automática? Quem recebe os avisos de vencimento?",
)
@_com_registro
def _vencimento(caso: Caso, registro: Registro) -> Resultado:
    dias = caso.dias(registro.expira)
    if dias is None:
        return nao_se_aplica("Este registro não publica a data de vencimento.")
    if dias > 0:
        return falha(ALTA, f"Venceu em {data_br(registro.expira)}, há {duracao(dias)}.")
    evidencia = f"Vence em {data_br(registro.expira)}, daqui a {duracao(dias)}."
    return falha(MEDIA, evidencia) if dias >= -30 else ok(evidencia)


_BLOQUEIOS = {
    "client hold": "suspenso pelo registrador",
    "server hold": "suspenso pelo registro",
    "inactive": "sem servidores de nomes",
    "pending delete": "em processo de exclusão",
    "redemption period": "vencido, em período de resgate",
    "nicbr inactive court order": "inativo por ordem judicial",
    "nicbr inactive cg": "inativo por decisão do CGI.br",
    "nicbr waiting inactivation": "em processo de desativação",
}


@regra(
    "DOM-03",
    DOMINIO,
    "Domínio sem bloqueio",
    problema="Domínio bloqueado",
    severidades="alta",
    impacto="Suspensão ou ordem judicial tira o fornecedor do ar e costuma indicar disputa, "
    "abuso ou falta de pagamento.",
    recomendacao="Não avance antes de entender o motivo do bloqueio.",
    pergunta="Por que o domínio está bloqueado no registro e qual o prazo para regularizar?",
    referencia="RFC 8056",
)
@_com_registro
def _bloqueio(caso: Caso, registro: Registro) -> Resultado:
    if not registro.situacoes:
        return inconclusiva("O registro não informou a situação do domínio.")
    achados = [_BLOQUEIOS[s] for s in registro.situacoes if s in _BLOQUEIOS]
    if achados:
        return falha(ALTA, f"Domínio {enumerar(achados)}.")
    return ok("Nenhuma suspensão no registro.")


@regra(
    "DOM-04",
    DOMINIO,
    "Domínio em nome de empresa",
    problema="Domínio em nome de pessoa física",
    severidades="baixa",
    impacto="Se o titular é uma pessoa física, o domínio não é um ativo da empresa. Em uma "
    "briga societária, essa pessoa pode levar o site e o e-mail.",
    recomendacao="Prefira fornecedores que controlam o próprio domínio.",
    pergunta="Quem é o titular do domínio e qual o vínculo com a empresa? Ele pode ser "
    "transferido para o CNPJ?",
)
@_com_registro
def _titular(caso: Caso, registro: Registro) -> Resultado:
    nome = f" ({registro.titular_nome})" if registro.titular_nome else ""
    if registro.titular_tipo == "cnpj" and registro.titular_cnpj:
        return ok(f"Registrado no CNPJ {cnpj.formatar(registro.titular_cnpj)}{nome}.")
    if registro.titular_tipo == "cpf":
        return falha(BAIXA, f"Registrado no CPF de uma pessoa física{nome}.")
    return nao_se_aplica("Este registro não publica o titular.")


@regra(
    "DOM-05",
    DOMINIO,
    "Titular confere com o CNPJ informado",
    problema="Domínio é de outra empresa",
    severidades="média, como indício",
    impacto="Quem assina o contrato pode não ser quem controla o site. Também acontece com "
    "grupos econômicos e quando a agência registra o domínio em nome dela.",
    recomendacao="Peça um documento que ligue as duas empresas.",
    pergunta="Qual a relação entre a empresa contratada e a empresa titular do domínio?",
)
@_com_registro
def _titular_confere(caso: Caso, registro: Registro) -> Resultado:
    informado, titular = caso.contexto.cnpj, registro.titular_cnpj
    if not informado:
        return pulada("Informe --cnpj para comparar com o titular do domínio.")
    if not titular:
        return nao_se_aplica("Este registro não publica o CNPJ do titular.")
    if cnpj.raiz(informado) == cnpj.raiz(titular):
        return ok("O titular do domínio é a empresa informada.")
    nome = f" ({registro.titular_nome})" if registro.titular_nome else ""
    return falha(
        MEDIA,
        f"O domínio está no CNPJ {cnpj.formatar(titular)}{nome}, e não no informado, "
        f"{cnpj.formatar(informado)}.",
        indicio=True,
    )


@regra(
    "DOM-06",
    DOMINIO,
    "Trava contra transferência",
    problema="Domínio sem trava de transferência",
    severidades="baixa",
    impacto="Sem a trava, quem invadir a conta no registrador transfere o domínio com mais "
    "facilidade.",
    recomendacao="Ative a trava de transferência (transfer lock) no painel do registrador.",
    pergunta="A conta do registrador usa segundo fator? A trava de transferência pode ser ativada?",
    referencia="RFC 8056; ATT&CK T1584.001",
)
@_com_registro
def _trava(caso: Caso, registro: Registro) -> Resultado:
    if len(caso.contexto.dominio.rsplit(".", 1)[-1]) == 2:
        return nao_se_aplica("Domínios de país têm regras próprias de transferência.")
    if not registro.situacoes:
        return inconclusiva("O registro não informou a situação do domínio.")
    if any("transfer prohibited" in s for s in registro.situacoes):
        return ok("Trava de transferência ativa.")
    return falha(BAIXA, "A trava de transferência não está ativa.")


@regra(
    "DOM-07",
    DOMINIO,
    "Domínio próprio",
    problema="Sem domínio próprio",
    severidades="média",
    impacto="Qualquer pessoa cria um subdomínio gratuito em minutos, sem se identificar. "
    "Não há titular, histórico nem e-mail próprio para verificar.",
    recomendacao="Exija contato por e-mail corporativo e confira o CNPJ por outro caminho.",
    pergunta="Por que a empresa não usa domínio próprio? Existe outro site ou e-mail oficial?",
)
def _dominio_proprio(caso: Caso) -> Resultado:
    if caso.contexto.plataforma:
        return falha(MEDIA, f"O site é um subdomínio de {caso.contexto.plataforma}.")
    return ok("Usa domínio próprio.")
