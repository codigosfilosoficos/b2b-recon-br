# Verificações

Gerado por `python3 -m b2brecon --regras > docs/REGRAS.md`. Um teste confere se este
arquivo está atualizado.

Gravidade e indício são decisões do projeto, não uma norma. Se a sua empresa pensa
diferente, mude a regra em `b2brecon/regras/` e os pesos em `b2brecon/risco.py`.

## Registro do domínio

### DOM-01 Domínio com histórico

**Falha como:** Domínio recente. **Gravidade:** alta (menos de 30 dias), média (180), baixa (365).

Falsos fornecedores costumam usar domínios recém-criados. Empresa nova de verdade também tem domínio novo, então peça outras provas de operação.

**O que fazer:** Confirme a operação por um canal que não dependa do site, como referências de clientes.

**Pergunte:** Desde quando a empresa opera e em qual domínio atendia antes deste?

### DOM-02 Vencimento do domínio

**Falha como:** Domínio vencido ou perto de vencer. **Gravidade:** alta (vencido), média (até 30 dias).

Se o domínio vencer, site e e-mail param, e outra pessoa pode registrá-lo e receber as mensagens destinadas ao fornecedor.

**O que fazer:** Peça a renovação por vários anos e a renovação automática.

**Pergunte:** A renovação do domínio é automática? Quem recebe os avisos de vencimento?

### DOM-03 Domínio sem bloqueio

**Falha como:** Domínio bloqueado. **Gravidade:** alta.

Suspensão ou ordem judicial tira o fornecedor do ar e costuma indicar disputa, abuso ou falta de pagamento.

**O que fazer:** Não avance antes de entender o motivo do bloqueio.

**Pergunte:** Por que o domínio está bloqueado no registro e qual o prazo para regularizar?

Referência: RFC 8056.

### DOM-04 Domínio em nome de empresa

**Falha como:** Domínio em nome de pessoa física. **Gravidade:** baixa.

Se o titular é uma pessoa física, o domínio não é um ativo da empresa. Em uma briga societária, essa pessoa pode levar o site e o e-mail.

**O que fazer:** Prefira fornecedores que controlam o próprio domínio.

**Pergunte:** Quem é o titular do domínio e qual o vínculo com a empresa? Ele pode ser transferido para o CNPJ?

### DOM-05 Titular confere com o CNPJ informado

**Falha como:** Domínio é de outra empresa. **Gravidade:** média, como indício.

Quem assina o contrato pode não ser quem controla o site. Também acontece com grupos econômicos e quando a agência registra o domínio em nome dela.

**O que fazer:** Peça um documento que ligue as duas empresas.

**Pergunte:** Qual a relação entre a empresa contratada e a empresa titular do domínio?

### DOM-06 Trava contra transferência

**Falha como:** Domínio sem trava de transferência. **Gravidade:** baixa.

Sem a trava, quem invadir a conta no registrador transfere o domínio com mais facilidade.

**O que fazer:** Ative a trava de transferência (transfer lock) no painel do registrador.

**Pergunte:** A conta do registrador usa segundo fator? A trava de transferência pode ser ativada?

Referência: RFC 8056; ATT&CK T1584.001.

### DOM-07 Domínio próprio

**Falha como:** Sem domínio próprio. **Gravidade:** média.

Qualquer pessoa cria um subdomínio gratuito em minutos, sem se identificar. Não há titular, histórico nem e-mail próprio para verificar.

**O que fazer:** Exija contato por e-mail corporativo e confira o CNPJ por outro caminho.

**Pergunte:** Por que a empresa não usa domínio próprio? Existe outro site ou e-mail oficial?

## Empresa

### EMP-01 CNPJ ativo

**Falha como:** CNPJ irregular ou não localizado. **Gravidade:** crítica (baixada, inapta ou nula), alta (suspensa), média (não localizada).

Empresa baixada, inapta ou nula não pode emitir nota fiscal eletrônica. Nota de empresa baixada ou inapta também não abate imposto, a não ser que você prove o pagamento e a entrega.

**O que fazer:** Confirme no comprovante de inscrição emitido no site da Receita.

**Pergunte:** Qual a situação atual do CNPJ? Pode enviar o comprovante de inscrição emitido hoje?

Referência: IN RFB 2.119/2022, arts. 49 e 51.

### EMP-02 Tempo de empresa

**Falha como:** Empresa recente. **Gravidade:** média (menos de 180 dias), baixa (365).

Empresa recente tem pouco histórico fiscal, judicial e de crédito para avaliar.

**O que fazer:** Reduza a exposição inicial: entregas menores e pagamento por etapa concluída.

**Pergunte:** Os sócios já atuaram no setor com outra empresa? Há clientes que possam dar referência?

### EMP-03 Sem insolvência declarada

**Falha como:** Empresa em insolvência. **Gravidade:** alta.

Em recuperação ou falência, adiantamentos viram crédito a receber em uma fila, e a entrega pode parar.

**O que fazer:** Evite adiantamento e consulte o administrador judicial antes de assinar.

**Pergunte:** O contrato está previsto no plano de recuperação? Quem é o administrador judicial?

Referência: Lei 11.101/2005.

### EMP-04 Quadro societário estável

**Falha como:** Entrada recente de sócio. **Gravidade:** baixa.

Troca recente de sócios pode ser rotina, mas também aparece em empresas compradas só para aproveitar um CNPJ antigo.

**O que fazer:** Peça a última alteração do contrato social.

**Pergunte:** O que motivou a entrada recente de sócios? Pode enviar a última alteração contratual?

### EMP-05 Capital compatível com o contrato

**Falha como:** Capital baixo para o contrato. **Gravidade:** média (menos de 1% do contrato), baixa (menos de 10%), como indício.

O capital social é declarado pela própria empresa e não prova caixa. Muito abaixo do contrato, sugere pouco patrimônio para cobrir um prejuízo.

**O que fazer:** Negocie garantia, seguro ou pagamento por etapa.

**Pergunte:** Que garantia a empresa oferece para um contrato deste valor?

### EMP-06 Sem sanção pública

**Falha como:** Empresa com sanção pública. **Gravidade:** crítica (vigente), baixa (encerrada).

Empresa no CEIS ou no CNEP foi punida por fraude, corrupção ou descumprimento de contrato público.

**O que fazer:** Leia o processo no Portal da Transparência antes de decidir.

**Pergunte:** Qual foi o motivo da sanção e o que mudou na empresa depois dela?

Referência: Lei 12.846/2013; Lei 14.133/2021.

### EMP-07 CNPJ à vista no site

**Falha como:** Site não mostra CNPJ. **Gravidade:** baixa (nenhuma fonte revelou a empresa), informativa.

Sem CNPJ, não dá para saber quem responde pelo site. Loja virtual é obrigada a mostrar; site institucional, não.

**O que fazer:** Peça o CNPJ de quem vai assinar e rode de novo com --cnpj.

**Pergunte:** Qual é o CNPJ que vai assinar o contrato e emitir a nota?

Referência: Decreto 7.962/2013, art. 2º.

## E-mail

### EML-01 SPF publicado e válido

**Falha como:** SPF ausente ou inválido. **Gravidade:** média (com e-mail ativo), baixa (sem).

O SPF lista quem pode enviar e-mail em nome do domínio. Ausente ou inválido, o destinatário não tem como conferir.

**O que fazer:** Publique um único registro SPF, com até 10 consultas DNS.

**Pergunte:** Quais serviços enviam e-mail em nome do domínio? O SPF pode ser corrigido?

Referência: RFC 7208.

### EML-02 SPF restritivo

**Falha como:** SPF aceita qualquer servidor. **Gravidade:** alta (+all), média (neutro ou sem all).

Um SPF permissivo autoriza qualquer servidor do mundo a enviar e-mail como se fosse o fornecedor.

**O que fazer:** Termine o registro com -all ou ~all.

**Pergunte:** Por que o SPF aceita qualquer servidor de envio?

Referência: RFC 7208, seção 5.1.

### EML-03 DMARC bloqueia falsificação

**Falha como:** E-mail do fornecedor pode ser falsificado. **Gravidade:** alta (sem DMARC e com SPF fraco), média, baixa (domínio sem e-mail).

Sem DMARC em quarantine ou reject, um golpista envia boleto ou troca de conta bancária com o endereço exato do fornecedor.

**O que fazer:** Publique DMARC com relatórios e avance de none para quarantine e reject. Do seu lado, confirme por telefone qualquer mudança de dados bancários.

**Pergunte:** Como vocês impedem que alguém envie boletos falsos usando o domínio de vocês? Quando o DMARC passa a bloquear?

Referência: RFC 9989; ATT&CK T1656.

### EML-04 DMARC completo

**Falha como:** DMARC com brechas. **Gravidade:** média (subdomínios de fora), baixa (sem relatórios), informativa (pct).

Subdomínio sem política continua falsificável, e sem relatórios ninguém fica sabendo dos abusos.

**O que fazer:** Use sp=reject e um endereço em rua= para receber os relatórios.

**Pergunte:** Quem acompanha os relatórios de DMARC? Os subdomínios também estão protegidos?

Referência: RFC 9989, seção 4.7; RFC 9990.

### EML-05 DKIM com chave forte

**Falha como:** Chave DKIM curta. **Gravidade:** alta (menos de 1024 bits), baixa (menos de 2048).

Quem fatorar a chave assina mensagens como o fornecedor. Com 512 bits isso já é barato; 1024 é o mínimo aceito, não o recomendado.

**O que fazer:** Troque por uma chave RSA de 2048 bits.

**Pergunte:** Quando a chave DKIM foi trocada pela última vez?

Referência: RFC 8301.

### EML-06 Entrega de e-mail cifrada

**Falha como:** Entrega de e-mail sem exigência de cifra. **Gravidade:** informativa.

Sem MTA-STS, quem controla a rede no caminho pode forçar o envio de e-mails sem cifra.

**O que fazer:** Publique MTA-STS e TLS-RPT.

Referência: RFC 8461; RFC 8460.

## DNS e superfície

### DNS-01 Domínio responde no DNS

**Falha como:** DNS frágil ou fora do ar. **Gravidade:** alta (não existe), média (um servidor só).

Domínio fora do DNS não tem site nem e-mail. Com um servidor de nomes só, uma falha derruba tudo.

**O que fazer:** Use pelo menos dois servidores de nomes, em redes diferentes.

**Pergunte:** O domínio está fora do ar de propósito? Quem administra o DNS?

Referência: RFC 2182.

### DNS-02 DNSSEC

**Falha como:** Sem DNSSEC. **Gravidade:** informativa.

Sem DNSSEC, uma resposta de DNS falsificada não é detectada.

**O que fazer:** Ative no provedor de DNS. No Registro.br, basta usar os servidores deles.

Referência: RFC 9364.

### DNS-03 Emissão de certificados restrita (CAA)

**Falha como:** Emissão de certificados sem restrição (CAA). **Gravidade:** informativa.

Sem CAA, qualquer autoridade certificadora pode emitir certificado para o domínio.

**O que fazer:** Publique CAA apenas com as certificadoras em uso e um contato em iodef.

Referência: RFC 8659.

### DNS-04 Sem subdomínio órfão

**Falha como:** Subdomínio órfão, sujeito a sequestro. **Gravidade:** alta, como indício.

O subdomínio aponta para um serviço que não existe mais. Em muitas plataformas, quem recriar esse recurso passa a publicar conteúdo no domínio do fornecedor.

**O que fazer:** Remova o CNAME ou recupere o recurso de destino.

**Pergunte:** Estes subdomínios ainda são usados? Quem remove o DNS quando um serviço é desligado?

Referência: ATT&CK T1584.001.

### DNS-05 Sem endereço interno publicado

**Falha como:** Endereço interno no DNS público. **Gravidade:** baixa.

Mostra a quem está de fora como a rede interna é organizada.

**O que fazer:** Use DNS interno para nomes internos.

**Pergunte:** Por que nomes internos estão no DNS público?

Referência: RFC 1918.

### DNS-06 Ambientes de teste fora da internet

**Falha como:** Ambiente de teste exposto. **Gravidade:** baixa, como indício.

Homologação costuma ter senha fraca, versão antiga e cópia de dados reais.

**O que fazer:** Restrinja por VPN ou lista de IPs, e não use dados reais em teste.

**Pergunte:** Os ambientes de homologação usam dados reais de clientes? Quem consegue acessar?

Referência: ATT&CK T1596.003.

### DNS-07 Painéis administrativos fora da internet

**Falha como:** Painel administrativo exposto. **Gravidade:** baixa, como indício.

Painel exposto é o primeiro lugar em que se testam senhas vazadas.

**O que fazer:** Restrinja por VPN ou lista de IPs e exija segundo fator.

**Pergunte:** Estes painéis exigem segundo fator? O acesso é restrito por rede?

Referência: ATT&CK T1596.003.

### DNS-08 Servidores atrás da CDN

**Falha como:** Servidor fora da proteção da CDN. **Gravidade:** baixa, como indício.

O site fica protegido por uma CDN, mas estes endereços não. Se um deles for o servidor de origem, dá para atacar sem passar pela proteção.

**O que fazer:** Aceite conexões na origem só a partir da CDN.

**Pergunte:** O servidor de origem aceita conexão direta ou só da CDN?

Referência: ATT&CK T1590.005.

## Site

### WEB-01 HTTPS com certificado válido

**Falha como:** Problema no HTTPS. **Gravidade:** alta (sem HTTPS ou inválido), média (cadeia incompleta ou vence em 7 dias).

Sem certificado válido, o visitante não sabe se está falando com o site certo.

**O que fazer:** Automatize a renovação do certificado.

**Pergunte:** Quem cuida da renovação do certificado? Existe alerta de vencimento?

Referência: RFC 9110, seção 4.3.4.

### WEB-02 HTTP leva para HTTPS

**Falha como:** Site abre sem cifra. **Gravidade:** média.

Quem digita o endereço sem https navega em texto aberto.

**O que fazer:** Redirecione toda a porta 80 para HTTPS.

**Pergunte:** Por que o site ainda atende sem cifra?

### WEB-03 HSTS

**Falha como:** HSTS ausente ou curto. **Gravidade:** baixa.

Sem HSTS, a primeira visita ainda pode ser desviada para HTTP.

**O que fazer:** Envie Strict-Transport-Security com max-age de pelo menos 6 meses.

Referência: RFC 6797.

### WEB-04 Política de conteúdo (CSP)

**Falha como:** CSP ausente ou frouxa. **Gravidade:** baixa (ausente), informativa (frouxa).

A CSP limita o estrago de um script injetado, como os que copiam dados de cartão.

**O que fazer:** Comece em modo de relatório e depois restrinja script-src com nonce.

Referência: W3C CSP Level 3.

### WEB-05 Proteção contra clickjacking

**Falha como:** Site pode ser embutido em outro. **Gravidade:** baixa.

Outro site pode carregar esta página em um quadro invisível e capturar cliques.

**O que fazer:** Use frame-ancestors na CSP ou X-Frame-Options.

Referência: CWE-1021.

### WEB-06 Tipo de arquivo respeitado

**Falha como:** Tipo de arquivo não é imposto. **Gravidade:** informativa.

O navegador pode interpretar um arquivo enviado por usuário como script.

**O que fazer:** Envie X-Content-Type-Options: nosniff.

Referência: WHATWG Fetch.

### WEB-07 Sem TLS antigo

**Falha como:** Aceita TLS 1.0 ou 1.1. **Gravidade:** média.

TLS 1.0 e 1.1 foram aposentados e não atendem a exigências como o PCI DSS.

**O que fazer:** Aceite apenas TLS 1.2 e 1.3.

**Pergunte:** Algum cliente ainda depende de TLS 1.0 ou 1.1? Quando serão desativados?

Referência: RFC 8996.

### WEB-08 Versão de software oculta

**Falha como:** Versão de software à mostra. **Gravidade:** baixa.

A versão exata permite procurar falhas conhecidas sem nenhuma tentativa.

**O que fazer:** Oculte a versão nos cabeçalhos e mantenha o software atualizado.

**Pergunte:** Com que frequência o servidor recebe atualizações de segurança?

Referência: CWE-200.

### WEB-09 Cookies protegidos

**Falha como:** Cookies sem proteção. **Gravidade:** baixa.

Cookie sem Secure trafega em HTTP. Sem HttpOnly, um script injetado rouba a sessão.

**O que fazer:** Marque cookies de sessão com Secure, HttpOnly e SameSite.

Referência: RFC 6265.

### WEB-10 Canal para relatar falhas (security.txt)

**Falha como:** Sem canal válido para relatar falhas. **Gravidade:** baixa (vencido), informativa (ausente).

Quem encontra uma falha não sabe a quem avisar, e o aviso não chega.

**O que fazer:** Publique /.well-known/security.txt com contato e validade.

**Pergunte:** Como alguém de fora avisa a empresa sobre uma falha de segurança?

Referência: RFC 9116.

### WEB-11 Autores do WordPress reservados

**Falha como:** Autores do WordPress à mostra. **Gravidade:** baixa.

A lista de autores entrega nomes de usuário para tentativas de senha.

**O que fazer:** Bloqueie /wp-json/wp/v2/users para visitantes e exija segundo fator.

**Pergunte:** O painel do WordPress exige segundo fator? Quem mantém os plugins atualizados?

Referência: CWE-200.

## Cruzamentos

### COR-01 CNPJ do site confere

**Falha como:** CNPJ do site não confere. **Gravidade:** alta, como indício.

Um site que mostra o CNPJ de outra empresa pode estar usando a reputação dela. Também ocorre em grupos econômicos.

**O que fazer:** Ligue para o telefone que consta na Receita, não para o do site.

**Pergunte:** Por que o CNPJ do site é diferente do CNPJ do contrato ou do domínio?

### COR-02 Ano de fundação tem lastro

**Falha como:** Ano de fundação sem lastro. **Gravidade:** média (5 anos ou mais de diferença), baixa (2 a 4), como indício.

O texto do site aceita qualquer ano. Registros públicos, não. A diferença também aparece quando a empresa mudou de nome, CNPJ ou domínio.

**O que fazer:** Peça contrato, nota ou publicação da época declarada.

**Pergunte:** Que documento comprova a atuação da empresa desde o ano divulgado?

### COR-03 Domínio e empresa da mesma época

**Falha como:** Domínio mais antigo que a empresa. **Gravidade:** informativa.

Domínio bem mais antigo que o CNPJ pode ter sido comprado. A reputação anterior não é deste fornecedor.

**O que fazer:** Veja no Wayback Machine o que funcionava no endereço antes.

Referência: ATT&CK T1583.001.
