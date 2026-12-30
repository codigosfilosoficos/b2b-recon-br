# Histórico de versões

## 5.2.1 (30/12/2026)

- O texto da EMP-01 explica o que muda para quem contrata uma empresa baixada ou inapta e cita a norma. Antes dizia que o contrato ficava sem uma das partes, o que não vale para a inapta.
- A pergunta ao fornecedor não repete mais a palavra "Motivo".

## 5.2.0 (30/12/2026)

### Novo

- O CNPJ sozinho também serve como alvo. A ferramenta consulta o cadastro, procura o site e só aceita o domínio com prova de que é da empresa.
- As sanções do CEIS e do CNEP não exigem mais chave: vêm da cópia mensal do OpenCNPJ. Com a chave, a consulta continua no Portal da Transparência.
- O resumo de `--lista` mostra o CNPJ ao lado do site.

### Mudou

- O JSON não traz mais `dominio_email`, que vinha sempre vazio, nem `consulta_sancoes`.

### Corrigido

- A comparação apontava fornecedores do fornecedor removidos quando só a consulta de e-mail tinha falhado.

## 5.1.1 (30/12/2026)

- Nomes que só respondem por um curinga não entram mais na contagem dos ambientes de teste.
- Até 1.000 subdomínios são analisados. Antes eram 300.

## 5.1.0 (30/12/2026)

Correções feitas depois da primeira execução contra as fontes reais.

### Novo

- Curingas do DNS são reconhecidos em qualquer nível. Nomes que só respondem por causa deles não contam mais como ativos.
- Verificação EMP-07: avisa quando o site não mostra CNPJ. Agora são 42.
- Quando o crt.sh falha, a ferramenta lê até cinco páginas do Cert Spotter e avisa que a lista é parcial.
- Nomes do mesmo ambiente de teste aparecem juntos, com a contagem.

### Corrigido

- O nível podia sair "baixo" sem que a empresa tivesse sido identificada.
- "CNPJ do site não confere" aparecia quando o site não mostrava CNPJ nenhum.
- Associações e órgãos públicos, que não têm capital social, eram reprovados com `--contrato`.
- O porte "Demais" da Receita era traduzido como "Médio ou grande".
- Um certificado curinga esconde os subdomínios, mas a lista vazia contava como aprovação.
- A comparação apontava subdomínios removidos quando só o crt.sh tinha falhado.
- Com a Receita fora do ar, o relatório dizia que faltava o CNPJ.

## 5.0.0 (30/12/2026)

Reescrita completa. A linha de comando mudou e não é compatível com a 4.0.

### Novo

- Modo passivo por padrão. O site do alvo só é visitado com `--ativo`.
- 41 regras com gravidade, evidência, indício e pergunta para o fornecedor.
- Cruzamentos: CNPJ do site, titular do domínio e ano de fundação contra registros públicos.
- Relatórios em HTML, Markdown, JSON e NDJSON, além do terminal.
- Comparação com um dossiê anterior, lista de fornecedores e código de saída para CI.
- CNPJ alfanumérico, em uso desde julho de 2026.
- Sanções do CEIS e do CNEP, com chave do Portal da Transparência.
- Demonstração sem internet com `--demo`.
- DNS, WHOIS e RDAP em Python puro. `dig` e `whois` deixaram de ser necessários.

### Corrigido

- O WHOIS só reconhecia domínios `.br`. Nos demais, a seção saía quase vazia.
- A falta de `dig` ou `whois`, ou uma demora, encerrava o programa com erro.
- Erro de rede na consulta ao WordPress aparecia como "protegida".
- Todo IP do SPF era chamado de "origem real", e uma faixa como `203.0.113.0/24` virava um endereço só.
- DMARC em `p=none` recebia sinal de aprovado, embora não bloqueie nada.
- Autores do WordPress eram descritos como "logins de admin vazados". Agora só a contagem é lida.
- Proteção contra clickjacking pela CSP era ignorada e contava como ausente.
- Textos do alvo iam direto para o terminal, inclusive sequências de escape.
- A ferramenta se apresentava ao site como navegador. Agora se identifica.
- O README dizia "100% passivo", mas a ferramenta acessava o site do alvo.

## 4.0 (30/12/2026)

- Primeira versão pública, em um único arquivo.
