# 🛡️ B2B-Recon-BR — Passive OSINT & Vendor Risk CLI

![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-blue?logo=python&logoColor=white)
![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero%20(stdlib)-brightgreen)
![Platform](https://img.shields.io/badge/Platform-macOS%20%7C%20Linux-lightgrey)
![Recon Mode](https://img.shields.io/badge/Recon-100%25%20Passive-orange)
![License MIT](https://img.shields.io/badge/License-MIT-purple)

Ferramenta CLI de **reconhecimento passivo (OSINT)**, **avaliação de risco de terceiros (TPRM / Due Diligence B2B)** e **auditoria de superfície externa**, escrita inteiramente com a biblioteca padrão do Python 3 (*Zero External Dependencies*).

> *"No mercado digital, o HTML aceita qualquer narrativa. Os protocolos DNS, os logs de transparência TLS e os registros societários não."*

---

## ⚡ Por que esta ferramenta existe?

Em processos de parceria comercial, contratação de fornecedores técnicos ou triagem de incidentes no Brasil, validar se uma operação digital possui lastro jurídico e maturidade mínima de segurança exige cruzar múltiplas fontes desconectadas (Registro.br, Receita Federal, DNS, Certificate Transparency, ASN e cabeçalhos HTTP).

O **B2B-Recon-BR** automatiza essa correlação em **~10 segundos**, identificando discrepâncias clássicas entre o posicionamento comercial e a infraestrutura real — como servidores compartilhados vazando o IP de origem por trás de WAF/CDN, ausência de políticas anti-spoofing (`_dmarc`), APIs administrativas expostas e CNPJs recém-criados com baixo capital social.

### Decisão de Arquitetura: *Zero Dependencies*
Projetado propositalmente **sem pacotes externos (`pip`)** — utilizando apenas `ssl`, `socket`, `urllib.request`, `json` e `subprocess` nativos, combinados com `whois` e `dig` do sistema operacional. Isso garante:
- Execução imediata em qualquer estação de resposta a incidentes, container ou Mac/Linux limpo.
- **Risco zero de ataques à cadeia de suprimentos (*Supply Chain / PyPI Typosquatting*)**.

---

## 🧭 Arquitetura e Pipeline de Coleta (7 Camadas)

```text
                    +-----------------------------+

                    |   Alvo (Domínio / CNPJ)     |
                    +--------------+--------------+
                                   |
       +---------------------------+---------------------------+

       |                           |                           |
       v                           v                           v
[1. Identidade & Lastro]   [2. DNS & Borda Web]       [3. Superfície & Código]
 ├─ WHOIS (registro.br)     ├─ Registros A / MX / TXT  ├─ CT Logs (crt.sh)
 ├─ Auto-extração CNPJ      ├─ Origin IP Leak via SPF  ├─ Fallback HackerTarget
 └─ Receita / QSA           ├─ TLS Socket (Porta 443)  ├─ GitHub API Activity
    (via BrasilAPI)         ├─ Hardening HTTP Headers  └─ WP REST User Enum
                            └─ ASN Mapping (ipinfo.io)
                                   |
                                   v
                    +-----------------------------+

                    |  Dossiê de Risco no Terminal|
                    +-----------------------------+
```

---

## 🔍 Matriz de Verificações e Vetores Auditados

| Módulo | Fonte / Protocolo | O que é auditado | Impacto / Risco Detectado |
| :--- | :--- | :--- | :--- |
| **`[1]` WHOIS** | `whois.registro.br` / Porta 43 | Titular civil/jurídico, CPF/CNPJ mascarado, criação e expiração | Domínios recém-criados (risco de fraude) ou registrados em nome de terceiros/laranjas. |
| **`[2]` Societário** | Receita Federal (`BrasilAPI`) | Razão social, status cadastral, capital social, CNAE, endereço e QSA | Empresas inaptas, sedes puramente virtuais ou subcapitalizadas (`<= R$ 5.000`). |
| **`[3]` DNS & SPF** | `dig` (`A`, `MX`, `TXT`) | Uso de e-mail corporativo vs. gratuito e parseamento de blocos `ip4:` no SPF | **Bypass de WAF/Cloudflare** por vazamento do IP real de origem no registro SPF. |
| **`[4]` Hardening** | HTTPS `HEAD` / `GET` | Fingerprinting passivo e checagem de `HSTS`, `CSP`, `X-Frame-Options`, `nosniff` | Ausência de proteções contra *Clickjacking*, *XSS*, *MIME Sniffing* e downgrade SSL. |
| **`[5]` Subdomínios**| `crt.sh` + `HackerTarget` | Logs públicos de *Certificate Transparency* com *fallback* anti-HTTP 429 | Painéis esquecidos (`cpanel.`, `dev.`, `homolog.`, `propostas.`) fora do proxy. |
| **`[6]` GitHub** | GitHub REST API | Idade da conta, repositórios públicos, linguagens e timestamp do último *push* | Inconsistência entre senioridade técnica declarada e histórico real de código. |
| **`[7]` Rede & App** | `ipinfo.io`, TLS Socket, `_dmarc` | ASN real do backend, expiração TLS, política DMARC e `/wp-json/wp/v2/users` | Hospedagem compartilhada exposta, **spoofing de boletos/e-mail** e vazamento de admin WP. |

---

## 🖥️ Exemplo Real de Execução (Baseline Blindado)

```text
$ ./b2brecon.py codigosfilosoficos.blog
================================================================
 AUDITORIA OSINT, INFRA & SEGURANÇA B2B v4.0
 Alvo: codigosfilosoficos.blog | Data: 2026-12-29 21:45:34
================================================================

[3] DNS, E-MAIL (MX) E EXPOSIÇÃO DE ORIGEM (SPF)
 IPs (A) : 104.21.14.58, 172.67.158.25
 E-mail  : ⚠️ Sem MX corporativo
 TXT     : "v=spf1 -all"

[4] STACK WEB, HEADERS & HARDENING
 server: cloudflare
 cf-ray: a71d05cecbe61a57-GRU
 Hardening: HSTS: ✅ | CSP: ✅ | X-Frame-Options: ✅ | X-Content-Type: ✅

[5] SUBDOMÍNIOS PÚBLICOS (SSL LOGS / PASSIVE DNS)
  • codigosfilosoficos.blog

[7] DATACENTER REAL (ASN), TLS, DMARC & EXPOSIÇÃO WP
 IP 104.21.14.58    -> AS13335 Cloudflare, Inc. | San Francisco/California (US)
 IP 172.67.158.25   -> AS13335 Cloudflare, Inc. | San Francisco/California (US)
 TLS/SSL : TLSv1.3 | Emissor: Google Trust Services | Expira: 2027-02-09 (41 dias)
 DMARC   : ✅ "v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s;"
 WP API  : ✅ Protegida ou não utiliza WordPress.
================================================================
```

---

## 🚀 Instalação e Uso

Pré-requisitos nativos em sistemas UNIX (macOS / Linux): `python3`, `whois` e `dig` (`dnsutils` / `bind-tools`).

```bash
git clone https://github.com/codigosfilosoficos/b2b-recon-br.git
cd b2b-recon-br
chmod +x b2brecon.py
```

### Modos de Operação

```bash
# 1. Apenas domínio (auto-extrai CNPJ se o WHOIS .br for pessoa jurídica)
./b2brecon.py empresa-alvo.com.br

# 2. Auditoria B2B completa (Domínio + CNPJ explícito + Perfil GitHub)
./b2brecon.py empresa-alvo.com.br 00.000.000/0001-91 usuario_github

# 3. Domínio + GitHub (sem CNPJ)
./b2brecon.py portfolio-alvo.com.br - usuario_github
```

---

## ⚖️ Aviso Ético e Conformidade (OPSEC & LGPD)

- **100% Passivo / Não-Intrusivo:** Esta ferramenta **não** realiza varredura de portas, fuzzing de diretórios, força bruta ou exploração ativa. Todas as informações provêm de bases públicas abertas (OSINT) e negociação TLS/HTTP padrão.
- **Finalidade:** Desenvolvida estritamente para *Due Diligence* empresarial, gestão de risco de fornecedores (GRC/TPRM), auditoria da própria superfície externa e fins educacionais em Defesa Cibernética.

---

## 👤 Autor

Desenvolvido por **Matheus Gagliotti** (`@codigosfilosoficos`) — Defesa Cibernética & Pesquisa em Segurança.  
Artigos e análises em **[codigosfilosoficos.blog](https://codigosfilosoficos.blog)**.
