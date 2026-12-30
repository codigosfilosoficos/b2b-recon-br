# Arquitetura

O programa separa três trabalhos: buscar fatos, julgar fatos e mostrar o resultado. Nenhuma etapa conhece os detalhes da outra.

```mermaid
flowchart LR
    cli[cli.py] --> motor[motor.py]
    motor --> coleta["coleta/<br>uma fonte por módulo"]
    coleta --> rede["rede.py, dns.py, whois.py"]
    coleta -->|Fatos| regras["regras/<br>funções puras"]
    regras -->|Verificacao| risco[risco.py]
    risco -->|Dossie| relatorio["relatorio/<br>terminal, HTML, Markdown, JSON"]
    anterior[(JSON anterior)] --> comparacao[comparacao.py]
    comparacao --> relatorio
```

| Parte | Responsabilidade |
| --- | --- |
| `coleta/` | Consulta uma fonte, limpa o texto e devolve fatos. Não julga |
| `regras/` | Recebe fatos e decide. Não acessa a rede |
| `risco.py` | Calcula índice, nível e cobertura |
| `comparacao.py` | Compara com um dossiê anterior |
| `relatorio/` | Escreve o mesmo dossiê em cada formato |
| `motor.py` | Roda as fontes em paralelo e isola a falha de cada uma |

## "Não sei" é um resultado

Esta é a decisão que mais afeta o código. Em `modelo.py`, `None` significa "não sei", e nunca "não tem". Uma regra que recebe `None` devolve `inconclusiva`.

Na versão 4.0, qualquer erro ao consultar o WordPress aparecia como "protegida". Uma falha de rede virava elogio. Agora:

- a fonte que falha entra na lista de fontes com o motivo;
- a verificação sai como "sem resposta";
- a cobertura cai, e com menos de 60% o nível não pode ser "baixo";
- sem confirmar a empresa na Receita, o nível também não pode ser "baixo";
- a comparação ignora o que não deu para ver nas duas execuções.

O teste `test_sem_nenhum_fato_nada_e_aprovado_nem_reprovado` protege essa ideia.

## Do CNPJ ao site

Com o domínio na mão, achar a empresa é direto: o registro.br publica o CNPJ do titular. O contrário não existe. Nenhuma das fontes usadas lista os domínios de um CNPJ, então `coleta/procura.py` trabalha com hipótese e prova:

1. Junta candidatos: o domínio do e-mail que a empresa declarou à Receita e nomes parecidos com o dela.
2. Descarta pelo DNS os que não existem, porque o registro.br limita as consultas.
3. Só aceita com prova: o titular no registro.br tem o mesmo CNPJ. Para o domínio do e-mail, também vale a página mostrar o CNPJ.

O e-mail sozinho não basta, porque muitas vezes é o do contador. A página sozinha também não, porque um site falso copia o nome e o CNPJ de propósito.

Sem prova, só o cadastro é avaliado, e as outras verificações saem como "sem resposta".

## Dois clientes HTTP

`ClienteFontes` fala com APIs conhecidas. Só aceita HTTPS, repete a consulta em erro passageiro e respeita `Retry-After`.

`ClienteAlvo` fala com o site investigado e desconfia dele. Em cada salto:

1. valida o nome e a porta (só 80 e 443);
2. resolve o nome e descarta endereço que não seja público, inclusive IPv4 escondido em IPv6;
3. conecta no IP que acabou de validar, em vez de resolver o nome outra vez.

O terceiro passo existe por causa do DNS rebinding: um servidor DNS malicioso pode responder com um IP público na checagem e com `127.0.0.1` na conexão. Como não há segunda consulta, não há o que trocar.

O timeout de um socket vale para cada leitura, não para o total. Um servidor que envia um byte por segundo nunca o atinge, então um cronômetro derruba a conexão no prazo.

## DNS próprio

`dns.py` monta e interpreta as mensagens do RFC 1035. Três pontos merecem atenção:

- **Compressão de nomes.** Um nome pode apontar para outro ponto da mensagem, e um ponteiro circular travaria o programa. A leitura exige que cada ponteiro volte para antes do anterior, o que garante o fim.
- **Resposta trocada.** O identificador e a pergunta precisam bater com o que foi enviado.
- **Privacidade.** A consulta leva a opção EDNS Client Subnet com prefixo zero (RFC 7871), que pede ao resolvedor para não repassar a rede de quem pergunta.

O transporte padrão é DNS sobre HTTPS. Com `--dns 192.0.2.53`, usa UDP e passa para TCP se a resposta vier truncada.

## Nome que responde não é nome que existe

Os logs de certificado guardam nomes antigos. Para saber quais continuam ativos, a ferramenta pergunta ao DNS. O problema é o curinga: com `*.hml.empresa.com.br`, qualquer nome abaixo de `hml` responde, até o que foi apagado há anos.

Por isso cada nível é testado com um nome sorteado, que ninguém criou:

1. Se o nome sorteado em `hml.empresa.com.br` não responde, os nomes daquele nível têm registro próprio.
2. Se ele responde igual ao nome real, não dá para distinguir os dois. O relatório mostra o curinga e guarda no JSON os nomes que ele cobre.
3. A busca sobe um nível de cada vez até achar onde o curinga foi criado.

O passo 1 é seguro porque, pelo RFC 4592, um curinga não vale abaixo de um nome que existe.

A comparação entre respostas usa o primeiro CNAME da cadeia, que é o registro do próprio alvo. O fim da cadeia muda com a região e a carga da CDN.

## SPF, DMARC e DKIM

- **SPF:** a norma ignora registros que exigem mais de 10 consultas DNS, contando as dos `include`. A contagem percorre a árvore com limite de profundidade, porque um registro malicioso pode incluir a si mesmo sem parar.
- **DMARC:** segue o RFC 9989, de maio de 2026, que substituiu o RFC 7489. A política é procurada subindo a árvore do DNS, `t=y` rebaixa a política em um nível e `pct` deixou de existir.
- **DKIM:** o tamanho da chave sai do próprio registro. São poucas linhas de ASN.1: abrir a sequência, chegar ao módulo e contar os bits.

## Regras

Cada regra é uma função pequena com seus textos ao lado:

```python
@regra(
    "EMP-02",
    EMPRESA,
    "Tempo de empresa",
    problema="Empresa recente",
    severidades="média (menos de 180 dias), baixa (365)",
    impacto="...",
    recomendacao="...",
    pergunta="...",
)
def _tempo_empresa(caso: Caso) -> Resultado: ...
```

Para criar uma, escreva a função no módulo da área, acrescente casos em `tests/test_regras.py` e gere o catálogo de novo. Um teste falha se a regra não tiver caso.

## Texto hostil

Tudo passa por `texto.limpar` na coleta, que remove controle, escape e inversão de direção. Depois, cada formato aplica o próprio escape. São duas barreiras independentes, e no HTML há uma terceira: a política de conteúdo proíbe script e carregamento externo.

A classe `DadosHostis`, em `tests/test_dossie.py`, preenche os campos com código malicioso e confere cada formato.
