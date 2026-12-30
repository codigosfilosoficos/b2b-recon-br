"""Regras que comparam fontes independentes entre si."""

from __future__ import annotations

from b2brecon import cnpj
from b2brecon.regras.base import (
    ALTA,
    BAIXA,
    CRUZAMENTO,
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
from b2brecon.regras.empresa import site_nao_lido
from b2brecon.texto import data_br, duracao, enumerar


@regra(
    "COR-01",
    CRUZAMENTO,
    "CNPJ do site confere",
    problema="CNPJ do site não confere",
    severidades="alta, como indício",
    impacto="Um site que mostra o CNPJ de outra empresa pode estar usando a reputação dela. "
    "Também ocorre em grupos econômicos.",
    recomendacao="Ligue para o telefone que consta na Receita, não para o do site.",
    pergunta="Por que o CNPJ do site é diferente do CNPJ do contrato ou do domínio?",
)
def _cnpj_do_site(caso: Caso) -> Resultado:
    fatos = caso.fatos
    if fatos.cnpjs_no_site is None:
        return site_nao_lido(caso)
    if not fatos.cnpjs_no_site:
        return nao_se_aplica("A página inicial não mostra CNPJ.")
    exibidos = [cnpj.formatar(c) for c in fatos.cnpjs_no_site]
    # Titular contra CNPJ informado é assunto da DOM-05; repetir aqui contaria em dobro.
    if caso.contexto.cnpj:
        texto, referencia = "o contrato é com o CNPJ", caso.contexto.cnpj
    elif fatos.registro and fatos.registro.titular_cnpj:
        texto, referencia = "o domínio pertence ao CNPJ", fatos.registro.titular_cnpj
    else:
        return ok(f"A página mostra {enumerar(exibidos, 3)}. Não há outro CNPJ para comparar.")
    if cnpj.raiz(referencia) in {cnpj.raiz(c) for c in fatos.cnpjs_no_site}:
        return ok(f"A página mostra o mesmo CNPJ ({fatos.origem_cnpjs}).")
    return falha(
        ALTA,
        f"A página mostra {enumerar(exibidos, 3)}, mas {texto} {cnpj.formatar(referencia)} "
        f"({fatos.origem_cnpjs}).",
        indicio=True,
    )


@regra(
    "COR-02",
    CRUZAMENTO,
    "Ano de fundação tem lastro",
    problema="Ano de fundação sem lastro",
    severidades="média (5 anos ou mais de diferença), baixa (2 a 4), como indício",
    impacto="O texto do site aceita qualquer ano. Registros públicos, não. A diferença também "
    "aparece quando a empresa mudou de nome, CNPJ ou domínio.",
    recomendacao="Peça contrato, nota ou publicação da época declarada.",
    pergunta="Que documento comprova a atuação da empresa desde o ano divulgado?",
)
def _fundacao(caso: Caso) -> Resultado:
    declarado = caso.contexto.fundacao
    if not declarado:
        return pulada("Informe --desde com o ano que a empresa divulga.")
    fatos = caso.fatos
    provas = {
        "abertura do CNPJ": fatos.empresa.abertura if fatos.empresa else None,
        "criação do domínio": fatos.registro.criado if fatos.registro else None,
        "primeiro certificado": fatos.superficie.primeiro_certificado if fatos.superficie else None,
        "primeira cópia no Wayback Machine": fatos.historico.primeira_captura
        if fatos.historico
        else None,
    }
    conhecidas = {nome: data for nome, data in provas.items() if data}
    if not conhecidas:
        return inconclusiva("Nenhuma fonte informou uma data para comparar.")
    nome = min(conhecidas, key=lambda n: conhecidas[n])
    diferenca = int(conhecidas[nome][:4]) - declarado
    evidencia = (
        f"Declara atuar desde {declarado}. O registro público mais antigo é de "
        f"{data_br(conhecidas[nome])} ({nome})."
    )
    if diferenca >= 2:
        return falha(MEDIA if diferenca >= 5 else BAIXA, evidencia, indicio=True)
    return ok(evidencia)


@regra(
    "COR-03",
    CRUZAMENTO,
    "Domínio e empresa da mesma época",
    problema="Domínio mais antigo que a empresa",
    severidades="informativa",
    impacto="Domínio bem mais antigo que o CNPJ pode ter sido comprado. A reputação anterior "
    "não é deste fornecedor.",
    recomendacao="Veja no Wayback Machine o que funcionava no endereço antes.",
    referencia="ATT&CK T1583.001",
)
def _mesma_epoca(caso: Caso) -> Resultado:
    fatos = caso.fatos
    if not caso.contexto.dominio:
        return inconclusiva(SEM_SITE)
    if caso.contexto.plataforma:
        return nao_se_aplica("O fornecedor não tem domínio próprio.")
    criado = caso.dias(fatos.registro.criado) if fatos.registro else None
    aberta = caso.dias(fatos.empresa.abertura) if fatos.empresa else None
    if criado is None or aberta is None:
        faltou = [
            nome
            for nome, dias in (("criação do domínio", criado), ("abertura do CNPJ", aberta))
            if dias is None
        ]
        return inconclusiva(f"Falta a data para comparar: {enumerar(faltou)}.")
    if criado - aberta > 365:
        return falha(INFO, f"O domínio é {duracao(criado - aberta)} mais antigo que o CNPJ.")
    return ok("As datas do domínio e do CNPJ são compatíveis.")
