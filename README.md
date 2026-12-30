# B2B-Recon-BR

[![testes](https://github.com/codigosfilosoficos/b2b-recon-br/actions/workflows/testes.yml/badge.svg)](https://github.com/codigosfilosoficos/b2b-recon-br/actions/workflows/testes.yml)

Fiz essa ferramenta para investigar fornecedor antes de assinar contrato. Você passa o site ou o CNPJ, ela junta o que é público e monta um relatório com o risco e o que perguntar para a empresa.

É só Python, não precisa instalar mais nada. ([in English](#in-english))

![Relatório de demonstração, com risco crítico, dados cadastrais e linha do tempo de uma empresa inventada](docs/img/relatorio.png)

## Testar

Essa demonstração usa uma empresa inventada e roda sem internet:

```bash
git clone https://github.com/codigosfilosoficos/b2b-recon-br
cd b2b-recon-br
python3 -m b2brecon --demo
```

Precisa de Python 3.9 ou mais novo, no Linux ou no macOS. No Windows eu não testei.

## Usar

Rode de dentro da pasta do projeto:

```bash
# pelo site
python3 -m b2brecon fornecedor.com.br

# só pelo CNPJ (ela tenta achar o site sozinha)
python3 -m b2brecon 12.ABC.345/01DE-35

# visita o site também e salva o relatório em HTML
python3 -m b2brecon fornecedor.com.br --ativo --html relatorio.html

# com o que você já sabe, ela compara mais coisa
python3 -m b2brecon fornecedor.com.br --cnpj 12.ABC.345/01DE-35 --desde 2009 --contrato 80000

# vários de uma vez: um por linha, com site, CNPJ ou site,CNPJ
python3 -m b2brecon --lista fornecedores.txt --pasta dossies
```

O resto das opções está em `python3 -m b2brecon --ajuda`. Se quiser o comando `b2brecon` em qualquer pasta: `pipx install git+https://github.com/codigosfilosoficos/b2b-recon-br`.

## O que ela olha

- se a empresa existe, se está ativa e se tem sanção pública (Receita, CEIS e CNEP)
- de quem é o domínio e desde quando
- se dá para mandar e-mail falso em nome dela (SPF, DKIM e DMARC)
- subdomínios e servidores que aparecem em fonte pública
- se o que ela conta bate: ano de fundação, CNPJ do site, capital
- como está o site, só com `--ativo`

São 42 verificações. Todas estão explicadas [aqui](docs/REGRAS.md).

## Onde ela já errou

A primeira versão que rodei de verdade deu "risco baixo" para o meu blog, que nem empresa é. Depois disse que 146 de 150 subdomínios de um domínio grande estavam ativos, e era o DNS que respondia sim para qualquer nome. Contei essa história [no blog](https://codigosfilosoficos.blog/laboratorios/b2b-recon-br-silencio-nao-e-aprovacao/).

Por causa disso, hoje funciona assim:

- Se uma fonte cai, aparece "sem resposta". Não conta como aprovado.
- "Risco baixo" só sai se a Receita confirmar que a empresa está ativa e se pelo menos 60% das verificações tiverem resposta.
- Quando é só uma suspeita, o relatório avisa que é indício e pesa metade.

O índice de 0 a 100 serve para comparar um fornecedor com outro. Os pesos fui eu que escolhi, não é ciência. Estão em `b2brecon/risco.py`, pode mudar.

## O que ela não faz

- Não olha processo, protesto nem dívida.
- A base da Receita que ela usa é atualizada uma vez por mês. Antes de assinar, confira no site da Receita.
- Só com o CNPJ, às vezes não acha o site. Se o domínio está no nome de um sócio, por exemplo.
- Subdomínio que nunca teve certificado próprio não aparece.
- Não achar DKIM não quer dizer que não tem. Pode estar com outro nome.
- Só lê a página inicial do site.
- As APIs são gratuitas e de vez em quando caem. Se acontecer, rode de novo mais tarde.

O resultado é um começo de conversa com o fornecedor. Não use para acusar ninguém.

## Quem fica sabendo que você pesquisou

Sem `--ativo`, ela não acessa o site do fornecedor. Mas as fontes recebem a consulta:

| Quem | O que recebe | Quando |
| --- | --- | --- |
| Cloudflare ou Google (DNS) | Nomes consultados | Quase sempre |
| Registro.br ou o registro do domínio | Domínio | Quase sempre |
| crt.sh, Cert Spotter ou HackerTarget | Domínio | Se houver site |
| Wayback Machine | Endereço do site | Se houver site |
| Team Cymru | Faixa do IP, por DNS | Se houver site |
| BrasilAPI ou Minha Receita, e OpenCNPJ | CNPJ | Se houver CNPJ |
| Portal da Transparência | CNPJ e a sua chave | Se você configurar a chave |
| GitHub | Nome da conta | Com `--github` |
| **O próprio fornecedor** | Uma visita identificada como B2B-Recon-BR | **Só com `--ativo`** |

O DNS do fornecedor também recebe perguntas, mas elas chegam pelo Cloudflare ou Google, sem o seu IP. Algumas são nomes sorteados que começam com `b2brecon-`.

Com `--ativo`, ela abre a página inicial, lê o `security.txt`, vê se um WordPress mostra a lista de autores e testa se o site aceita TLS antigo. Não varre porta, não testa senha e não explora falha.

## Acompanhar um fornecedor

Salve o resultado e compare depois:

```bash
python3 -m b2brecon fornecedor.com.br --json marco.json
python3 -m b2brecon fornecedor.com.br --anterior marco.json --falhar-em alta
```

Ela mostra o que piorou, o que melhorou e o que mudou. Com `--falhar-em`, o comando termina com código 3 se tiver achado daquela gravidade para cima, bom para deixar agendado. Para mandar para um SIEM, use `--ndjson`.

As sanções vêm da cópia mensal do [OpenCNPJ](https://opencnpj.org). Se preferir direto do Portal da Transparência, pegue uma [chave gratuita](https://portaldatransparencia.gov.br/api-de-dados) e coloque em `PORTAL_TRANSPARENCIA_TOKEN`.

## Como foi feito

Boa parte do código e dos testes eu fiz com ajuda de IA.

Não usa nenhuma biblioteca de fora. Achei estranho uma ferramenta que avalia fornecedor depender de um monte de pacote de terceiro.

O site investigado pode ser malicioso, então ela não segue redirecionamento para rede interna, limpa o que vai para o terminal e gera um HTML sem JavaScript. Nome de pessoa física aparece só com as iniciais, e CPF não é guardado. A parte técnica está em [ARQUITETURA.md](docs/ARQUITETURA.md).

Para rodar os testes, que não usam internet:

```bash
python3 -m unittest
```

Achou erro? Abre uma issue.

## In English

B2B-Recon-BR checks Brazilian vendors using public sources only. Give it a website or a CNPJ (company tax ID) and it reports 42 checks, with evidence and questions to ask the vendor. Python standard library only. It never visits the vendor's website unless you pass `--ativo`. If a source fails, the check shows as unanswered, not as a pass. Much of the code was written with AI help. Reports are in Portuguese. Try `python3 -m b2brecon --demo`.

## Licença

[MIT](LICENSE). O arquivo `b2brecon/_sufixos.py` vem da [Public Suffix List](https://publicsuffix.org) e segue a [MPL 2.0](LICENSES/MPL-2.0.txt).

[Matheus Gagliotti](https://codigosfilosoficos.blog)
