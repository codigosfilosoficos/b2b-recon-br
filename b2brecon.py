#!/usr/bin/env python3
import sys, re, ssl, json, socket, datetime, subprocess, urllib.request

C_BOLD, C_CYAN, C_GREEN, C_YEL, C_RED, C_END = "\033[1m", "\033[1;36m", "\033[1;32m", "\033[1;33m", "\033[1;31m", "\033[0m"

def sh(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
    return r.stdout.strip()

def get_json(url, timeout=12):
    req = urllib.request.Request(url, headers={"User-Agent": "DueDiligenceCLI/4.0", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))

if len(sys.argv) < 2:
    print(f"{C_BOLD}Uso:{C_END} ~/checar.py <dominio.com.br> [cnpj_ou_-] [usuario_github]")
    sys.exit(1)

alvo = re.sub(r"^https?://", "", sys.argv[1]).split("/")[0].lower()
cnpj_arg = sys.argv[2] if len(sys.argv) > 2 else "-"
gh_user = sys.argv[3] if len(sys.argv) > 3 else ""

print(f"{C_CYAN}{'='*64}{C_END}")
print(f"{C_BOLD} AUDITORIA OSINT, INFRA & SEGURANÇA B2B v4.0{C_END}")
print(f" Alvo: {C_GREEN}{alvo}{C_END} | Data: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
print(f"{C_CYAN}{'='*64}{C_END}")

# [1] WHOIS DIRETO (Sem ruído da IANA para .br)
print(f"\n{C_YEL}[1] TITULARIDADE E IDADE DO DOMÍNIO (WHOIS){C_END}")
whois_cmd = ["whois", "-h", "whois.registro.br", alvo] if alvo.endswith(".br") else ["whois", alvo]
whois_out = sh(whois_cmd)
chaves_w = ("domain:", "owner:", "ownerid:", "responsible:", "person:", "e-mail:", "created:", "changed:", "expires:", "nserver:", "status:")
for line in whois_out.splitlines():
    if line.lower().startswith(chaves_w):
        print(f" {line}")
    if (cnpj_arg == "-" or not cnpj_arg) and line.lower().startswith("ownerid:"):
        nums = re.sub(r"\D", "", line)
        if len(nums) == 14:
            cnpj_arg = nums
            print(f" {C_GREEN}[+] CNPJ extraído do WHOIS: {cnpj_arg}{C_END}")

# [2] RECEITA FEDERAL (BrasilAPI)
cnpj_clean = re.sub(r"\D", "", cnpj_arg)
print(f"\n{C_YEL}[2] DADOS SOCIETÁRIOS E RECEITA FEDERAL{C_END}")
if len(cnpj_clean) == 14:
    try:
        b_host = "brasilapi" + ".com.br"
        d = get_json(f"https://{b_host}/api/cnpj/v1/{cnpj_clean}")
        cap = float(d.get("capital_social") or 0)
        cap_br = f"R$ {cap:,.2f}".replace(",", "X").replace(".", ",").replace("X", ".")
        print(f" Razão Social     : {d.get('razao_social')} ({d.get('nome_fantasia') or 'Sem Fantasia'})")
        print(f" Situação / Início: {d.get('descricao_situacao_cadastral')} | Aberta em: {d.get('data_inicio_atividade')}")
        print(f" Capital / Porte  : {cap_br} | {d.get('porte')} ({d.get('natureza_juridica')})")
        print(f" CNAE Principal   : {d.get('cnae_fiscal_descricao')} ({d.get('cnae_fiscal')})")
        print(f" Endereço Fiscal  : {d.get('logradouro')}, {d.get('numero')} ({d.get('complemento') or ''}) - {d.get('bairro')} - {d.get('municipio')}/{d.get('uf')}")
        print(f" Contato Receita  : Tel: {d.get('ddd_telefone_1') or 'N/A'} | E-mail: {d.get('email') or 'N/A'}")
        for s in (d.get("qsa") or []):
            print(f"  • Sócio: {s.get('nome_socio')} | {s.get('qualificacao_socio')} | Doc: {s.get('cnpj_cpf_do_socio')} | {s.get('faixa_etaria')}")
        if cap <= 5000:
            print(f" {C_RED}[!] ⚠️  Capital social baixo ({cap_br}) -> priorize 50/50 ou à vista.{C_END}")
    except Exception as e:
        print(f" Erro BrasilAPI: {e}")
else:
    print(" CNPJ não informado (domínio registrado em CPF).")

# [3] DNS, MX, TXT, SPF & DMARC
print(f"\n{C_YEL}[3] DNS, E-MAIL (MX) E EXPOSIÇÃO DE ORIGEM (SPF){C_END}")
ips_a = [x for x in sh(["dig", alvo, "A", "+short"]).splitlines() if re.match(r"^\d+\.", x)]
mx_out = sh(["dig", alvo, "MX", "+short"])
txt_out = sh(["dig", alvo, "TXT", "+short"])
dmarc_out = sh(["dig", f"_dmarc.{alvo}", "TXT", "+short"])
spf_ips = re.findall(r"ip4:(\d+\.\d+\.\d+\.\d+)", txt_out)

print(f" IPs (A) : {', '.join(ips_a) if ips_a else 'Nenhum'}")
print(f" E-mail  : {mx_out.splitlines()[0] if mx_out else C_RED + '⚠️ Sem MX corporativo' + C_END}")
for t in txt_out.splitlines():
    print(f" TXT     : {t}")
if spf_ips:
    print(f" {C_RED}[!] IP real de origem exposto no SPF: {', '.join(spf_ips)}{C_END}")

# [4] STACK HTTP & HARDENING
print(f"\n{C_YEL}[4] STACK WEB, HEADERS & HARDENING{C_END}")
try:
    req = urllib.request.Request(f"https://{alvo}", headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=10) as r:
        hdrs = {k.lower(): v for k, v in r.info().items()}
        for k in ("server", "x-powered-by", "x-litespeed-cache", "cf-ray", "x-redirect-by"):
            if k in hdrs:
                print(f" {k}: {hdrs[k]}")
        sec = {"strict-transport-security": "HSTS", "content-security-policy": "CSP", "x-frame-options": "X-Frame-Options", "x-content-type-options": "X-Content-Type"}
        res_sec = [f"{lbl}: {'✅' if k in hdrs else '⚠️ Ausente'}" for k, lbl in sec.items()]
        print(" Hardening: " + " | ".join(res_sec))
except Exception as e:
    print(f" Erro HTTP: {e}")

# [5] SUBDOMÍNIOS (crt.sh com Fallback automático HackerTarget se der 429)
print(f"\n{C_YEL}[5] SUBDOMÍNIOS PÚBLICOS (SSL LOGS / PASSIVE DNS){C_END}")
subs = set()
try:
    c_host = "crt" + ".sh"
    for item in get_json(f"https://{c_host}/?q=%25.{alvo}&output=json", timeout=12):
        for n in item.get("name_value", "").splitlines():
            subs.add(n.strip().lower())
except Exception:
    try:
        ht_host = "api.hackertarget" + ".com"
        req_ht = urllib.request.Request(f"https://{ht_host}/hostsearch/?q={alvo}", headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req_ht, timeout=10) as r:
            for line in r.read().decode("utf-8").splitlines():
                if "," in line and "API count" not in line:
                    subs.add(line.split(",")[0].strip().lower())
    except Exception as e2:
        print(f" Fontes de subdomínios ocupadas ({e2})")
for s in sorted(subs):
    print(f"  • {s}")
if not subs:
    print("  • Nenhum subdomínio extra listado.")

# [6] GITHUB (Opcional)
if gh_user:
    print(f"\n{C_YEL}[6] AUDITORIA DE GITHUB ({gh_user}){C_END}")
    try:
        gh_host = "api.github" + ".com"
        u = get_json(f"https://{gh_host}/users/{gh_user}")
        print(f" Perfil  : {u.get('name')} (@{u.get('login')}) | Local: {u.get('location') or 'N/A'}")
        print(f" Bio     : {u.get('bio') or 'N/A'}")
        print(f" Criado  : {(u.get('created_at') or '')[:10]} | Repos: {u.get('public_repos')} | Site: {u.get('blog') or 'N/A'}")
        for rp in get_json(f"https://{gh_host}/users/{gh_user}/repos?per_page=6&sort=pushed"):
            fk = " [FORK]" if rp.get("fork") else ""
            print(f"  • {rp.get('name')}{fk} ({rp.get('language') or 'N/A'}) | Criado: {(rp.get('created_at') or '')[:10]} | Push: {(rp.get('pushed_at') or '')[:10]}")
    except Exception as e:
        print(f" Erro GitHub: {e}")

# [7] ASN, TLS, DMARC & WORDPRESS REST API
print(f"\n{C_YEL}[7] DATACENTER REAL (ASN), TLS, DMARC & EXPOSIÇÃO WP{C_END}")
ip_host = "ipinfo" + ".io"
for ip in sorted(set(ips_a + spf_ips)):
    try:
        inf = get_json(f"https://{ip_host}/{ip}/json", timeout=8)
        tag = " [ORIGEM SPF]" if ip in spf_ips and ip not in ips_a else ""
        print(f" IP {ip:15}{tag} -> {inf.get('org')} | {inf.get('city')}/{inf.get('region')} ({inf.get('country')})")
    except Exception:
        pass

try:
    ctx = ssl.create_default_context()
    with socket.create_connection((alvo, 443), timeout=8) as sock:
        with ctx.wrap_socket(sock, server_hostname=alvo) as ssock:
            cert = ssock.getpeercert()
            iss = {k: v for sub in cert.get("issuer", ()) for k, v in sub}
            exp = datetime.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=datetime.timezone.utc)
            dias = (exp - datetime.datetime.now(datetime.timezone.utc)).days
            print(f" TLS/SSL : {ssock.version()} | Emissor: {iss.get('organizationName')} | Expira: {exp.strftime('%Y-%m-%d')} ({dias} dias)")
except Exception as e:
    print(f" TLS/SSL : ⚠️ Erro ({e})")

print(f" DMARC   : {'✅ ' + dmarc_out if dmarc_out else C_RED + '⚠️ AUSENTE (vulnerável a spoofing de e-mail)' + C_END}")

try:
    users = get_json(f"https://{alvo}/wp-json/wp/v2/users", timeout=7)
    if isinstance(users, list) and users:
        slugs = ", ".join(str(u.get("slug")) for u in users if u.get("slug"))
        print(f" WP API  : {C_RED}⚠️ Exposta! Logins de admin vazados: {slugs}{C_END}")
except Exception:
    print(" WP API  : ✅ Protegida ou não utiliza WordPress.")

print(f"\n{C_CYAN}{'='*64}{C_END}")

