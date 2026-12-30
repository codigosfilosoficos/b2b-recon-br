# B2B-Recon-BR

[![testes](https://github.com/codigosfilosoficos/b2b-recon-br/actions/workflows/testes.yml/badge.svg)](https://github.com/codigosfilosoficos/b2b-recon-br/actions/workflows/testes.yml)

Monta um dossiê de risco de um fornecedor brasileiro a partir de fontes públicas e diz o que perguntar a ele antes de assinar o contrato. Python puro, sem nenhuma dependência. ([English summary](#english-summary))

![Início do relatório em HTML, com um carimbo de risco crítico, os dados cadastrais e a linha do tempo de uma empresa fictícia](docs/img/relatorio.png)

## Experimente agora

A demonstração roda sem internet, com uma empresa fictícia:

```bash
git clone https://github.com/codigosfilosoficos/b2b-recon-br
cd b2b-recon-br
python3 -m b2brecon --demo
```

Só precisa de Python 3.9 ou mais novo, em Linux ou macOS.

## O que ele responde

| Pergunta | Onde procura |
| --- | --- |
| A empresa existe e está regular? | Receita Federal, CEIS e CNEP |
| Quem controla o domínio? | RDAP, com WHOIS de reserva |
| Alguém consegue enviar boleto falso em nome dela? | SPF, DKIM e DMARC |
| O que ela deixou exposto? | Logs de certificados, DNS e dono de cada IP |
| O site é bem cuidado? | HTTP e TLS, só no modo ativo |
| A história que ela conta tem lastro? | Datas de quatro fontes e o CNPJ exibido no site |

São 42 verificações. O [catálogo](docs/REGRAS.md) explica cada uma: por que importa, o que fazer e o que perguntar.

## Uso

```bash
# Modo passivo: só consulta terceiros, nunca o site do fornecedor
python3 -m b2brecon fornecedor.com.br

# Só com o CNPJ: ele procura o site e só aceita com prova de que é da empresa
python3 -m b2brecon 12.ABC.345/01DE-35

# Modo ativo: também visita o site, e grava o relatório para anexar ao processo
python3 -m b2brecon fornecedor.com.br --ativo --html relatorio.html

# Com o que você já sabe, ele compara mais coisas
python3 -m b2brecon fornecedor.com.br --cnpj 12.ABC.345/01DE-35 --desde 2009 --contrato 80000

# Vários fornecedores, do maior risco para o menor
python3 -m b2brecon --lista fornecedores.txt --pasta dossies
```

Na lista, cada linha tem o site, o CNPJ ou os dois separados por vírgula.

`python3 -m b2brecon --ajuda` mostra todas as opções. Para ter o comando `b2brecon` no terminal, use `pipx install git+https://github.com/codigosfilosoficos/b2b-recon-br`. Para levar tudo em um arquivo só:

```bash
mkdir -p build && cp -r b2brecon b2brecon/__main__.py build/
python3 -m zipapp build -o b2brecon.pyz
python3 b2brecon.pyz --demo
```

As sanções do CEIS e do CNEP vêm da cópia mensal do [OpenCNPJ](https://opencnpj.org). Para consultar direto no Portal da Transparência, defina uma [chave gratuita](https://portaldatransparencia.gov.br/api-de-dados) em `PORTAL_TRANSPARENCIA_TOKEN`.

### Acompanhar um fornecedor

Guarde o JSON e compare depois. A ferramenta mostra o que piorou, o que melhorou e o que mudou, como um subdomínio novo ou outro titular no domínio:

```bash
python3 -m b2brecon fornecedor.com.br --json marco.json
python3 -m b2brecon fornecedor.com.br --anterior marco.json --json abril.json --falhar-em alta
```

Com `--falhar-em`, o código de saída é 3 quando há achado naquela gravidade ou acima, o que serve para agendamento e CI. Com `--ndjson`, sai um evento por linha, pronto para um SIEM:

```json
{"timestamp":"2026-12-29T21:45:34-03:00","b2brecon":{"evento":"achado","alvo":"aurora-transportes.example","regra":"EML-03","severidade":"alta"}}
```

## Como ler o resultado

- **Sem resposta não é aprovação.** Se uma fonte cai, a verificação sai como "sem resposta" e a cobertura diminui. O nível só aparece como baixo quando a empresa está ativa na Receita e a cobertura chega a 60%.
- **Indício não é prova.** Quando a evidência só sugere, o achado vem marcado e pesa metade. O CNPJ do site pode ser diferente porque é golpe ou porque é do mesmo grupo econômico.
- **O índice serve para ordenar.** Cada falha ocupa uma parte do que ainda falta para 100: crítica 60%, alta 25%, média 10%, baixa 2%. É uma escolha deste projeto, não uma medida científica, e fica em `b2brecon/risco.py`.

## Quem fica sabendo da consulta

| Quem | O que recebe | Quando |
| --- | --- | --- |
| Cloudflare ou Google (DNS sobre HTTPS) | Nomes consultados | Sempre |
| Registro.br ou o registro do domínio | Domínio | Sempre |
| crt.sh e Cert Spotter (HackerTarget de reserva) | Domínio | Sempre |
| Wayback Machine | Endereço do site | Sempre |
| Team Cymru | Faixa do IP, por DNS | Sempre |
| BrasilAPI ou Minha Receita | CNPJ | Se houver CNPJ |
| OpenCNPJ | CNPJ | Se houver CNPJ |
| Portal da Transparência | CNPJ e a sua chave | Se houver chave |
| GitHub | Nome da conta | Com `--github` |
| **O próprio fornecedor** | Uma visita identificada como B2B-Recon-BR | **Só com `--ativo`** |

O modo ativo abre a página inicial por HTTP e HTTPS, lê `security.txt`, conta os autores se o site for WordPress e tenta uma conexão com TLS antigo. Não varre portas, não testa senhas e não explora falhas.

Quando você informa só o CNPJ, o DNS e o Registro.br também recebem os nomes que a busca do site testa.

No modo passivo, os servidores DNS do fornecedor recebem perguntas do resolvedor público, sem o seu endereço. Algumas usam nomes sorteados, com o prefixo `b2brecon-`, para reconhecer curingas.

## Decisões de projeto

**Nenhuma dependência.** Uma ferramenta que avalia a cadeia de fornecedores não deveria aumentar a sua. O cliente DNS, o WHOIS e a leitura das chaves DKIM são código próprio, e nem `dig` nem `whois` precisam estar instalados.

**O alvo é tratado como hostil.** Ele controla o DNS, o site e quase todos os textos do relatório:

- redirecionamento para rede interna é recusado, e a conexão usa o mesmo IP que foi validado, o que evita SSRF e troca de DNS no meio do caminho;
- sequências de escape são removidas antes de chegar ao terminal;
- o relatório em HTML não tem JavaScript e proíbe qualquer carregamento externo;
- respostas têm limite de tamanho e de tempo.

**Dados pessoais no mínimo.** Nomes de pessoas físicas aparecem só com as iniciais, a não ser que você use `--mostrar-pessoais`. CPF nunca é guardado, e os arquivos são gravados com leitura só para você.

**CNPJ com letras.** A Receita emite CNPJ alfanumérico desde julho de 2026. A validação aceita os dois formatos.

A [arquitetura](docs/ARQUITETURA.md) mostra como as partes se encaixam.

## Limites

- A base aberta da Receita é atualizada uma vez por mês. Confirme a situação no comprovante oficial antes de assinar.
- Só com o CNPJ, a busca pode não achar o site, por exemplo quando o domínio está no nome de um sócio. Nesse caso só o cadastro é avaliado, e o nível nunca sai baixo.
- Subdomínio que nunca teve certificado público não aparece. Um certificado curinga, como `*.empresa.com.br`, também esconde os nomes.
- Com um curinga no DNS, até nome apagado responde. Nesse caso o relatório mostra o curinga no lugar dos nomes.
- Não encontrar DKIM não prova que falta: o seletor pode ter outro nome.
- Só a página inicial é lida. O CNPJ pode estar em outra.
- Não consulta processos, protestos nem dívidas.
- As APIs usadas são gratuitas e às vezes ficam fora do ar ou limitam as consultas.

## Uso responsável

Feito para avaliar fornecedores, cuidar da própria superfície externa e estudar. Tenha uma finalidade legítima para tratar os dados, como pede a LGPD, e trate o resultado como ponto de partida para conversar com o fornecedor, não como acusação.

## Desenvolvimento

Os testes não usam a internet e também não têm dependências:

```bash
python3 -m unittest
```

Mudou uma regra? Atualize o catálogo com `python3 -m b2brecon --regras > docs/REGRAS.md`. Um teste avisa se ele ficar para trás.

## English summary

B2B-Recon-BR builds a vendor risk dossier for Brazilian companies from public sources, using only the Python standard library. Give it a website or just a CNPJ, the company tax ID. It cross-checks the federal company registry, domain registration (RDAP), email authentication, certificate transparency logs and the vendor's website, then reports 42 checks with evidence, confidence and questions to ask the vendor. It is passive by default: the vendor is contacted only with `--ativo`. Failed sources lower the coverage score and never count as a pass. Output formats are terminal, HTML, Markdown, JSON and NDJSON for SIEM. Try it offline with `python3 -m b2brecon --demo`. The interface and reports are in Portuguese.

## Licença

[MIT](LICENSE). O arquivo `b2brecon/_sufixos.py` vem da [Public Suffix List](https://publicsuffix.org) e continua sob a [MPL 2.0](LICENSES/MPL-2.0.txt).

Feito por [Matheus Gagliotti](https://codigosfilosoficos.blog).
