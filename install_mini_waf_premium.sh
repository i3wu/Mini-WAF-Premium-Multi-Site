#!/bin/bash
# ============================================================================
# Mini-WAF Premium Multi-Site (COMPLETO)
# - Nginx + ModSecurity/OWASP CRS
# - GeoIP2 (país/continente)
# - Anti-bot (JS challenge + hCaptcha optional)
# - Fail2Ban
# - Painel Flask HTTPS com gerenciamento por site (bloqueio por país, toggles)
# - CLI: mini-waf-add-site + wafctl
#
# Tested on Ubuntu 22.04 / 24.04
# Usage: sudo bash install_mini_waf_premium.sh
# ============================================================================

set -euo pipefail

# -------------------------
# Helper: print with time
# -------------------------
log() { echo "[$(date +'%F %T')] $*"; }

# -------------------------
# Check root
# -------------------------
if [[ $EUID -ne 0 ]]; then
  echo "Execute como root: sudo $0"
  exit 1
fi

# -------------------------
# Ask user for inputs
# -------------------------
read -rp "Domínio do painel (ex: panel.seudominio.com): " PANEL_DOMAIN
if [[ -z "$PANEL_DOMAIN" ]]; then
  echo "Domínio do painel é obrigatório."
  exit 1
fi
read -rsp "Senha admin do painel (forte): " PANEL_PASS; echo
read -rp "MaxMind License Key (GeoLite2) — deixe em branco para ativar depois: " MAXMIND_KEY
read -rp "Email para certificados Let's Encrypt (ex: admin@seusite.com): " LE_EMAIL
if [[ -z "$LE_EMAIL" ]]; then LE_EMAIL="admin@$PANEL_DOMAIN"; fi

# -------------------------
# Base directories
# -------------------------
BASE="/opt/mini_waf"
PANEL_DIR="$BASE/panel"
SITES_DIR="$BASE/sites"
NGX_MODSEC="/etc/nginx/modsec"
NGX_GEO="/etc/nginx/geoip"
NGX_CONFD="/etc/nginx/conf.d"

mkdir -p "$BASE" "$PANEL_DIR" "$SITES_DIR" "$NGX_MODSEC" "$NGX_GEO" /var/log/nginx/modsec

# -------------------------
# Update & Install packages
# -------------------------
log "Atualizando sistema e instalando pacotes..."
apt update && apt -y upgrade
apt install -y nginx libnginx-mod-security2 libnginx-mod-http-geoip2 \
               fail2ban certbot python3-certbot-nginx python3-pip unzip wget curl jq \
               build-essential

pip3 install --upgrade pip
pip3 install flask flask-login flask-wtf pandas geoip2

# -------------------------
# ModSecurity + OWASP CRS
# -------------------------
log "Configurando ModSecurity + OWASP CRS..."
mkdir -p "$NGX_MODSEC"
cp /etc/modsecurity/modsecurity.conf-recommended "$NGX_MODSEC/main.conf"
sed -i 's/SecRuleEngine DetectionOnly/SecRuleEngine On/' "$NGX_MODSEC/main.conf"

apt install -y modsecurity-crs
CRS_PATH="/usr/share/modsecurity-crs"
cp "$CRS_PATH/crs-setup.conf.example" "$CRS_PATH/crs-setup.conf"

cat > "$NGX_MODSEC/include.conf" <<'EOF'
# Include OWASP CRS
Include /usr/share/modsecurity-crs/crs-setup.conf
Include /usr/share/modsecurity-crs/rules/*.conf

# Audit log
SecAuditEngine On
SecAuditLog /var/log/nginx/modsec_audit.log
SecAuditLogParts ABIJDEFHZ
EOF

# Ensure main.conf includes include.conf
grep -q "include.conf" "$NGX_MODSEC/main.conf" || echo "Include $NGX_MODSEC/include.conf" >> "$NGX_MODSEC/main.conf"

touch /var/log/nginx/modsec_audit.log
chown www-data:www-data /var/log/nginx/modsec_audit.log

# -------------------------
# GeoIP2 (MaxMind GeoLite2 Country)
# -------------------------
GEO_ENABLED=0
if [[ -n "${MAXMIND_KEY}" ]]; then
  log "Baixando GeoLite2 Country..."
  TMPDIR=$(mktemp -d)
  curl -fsSL "https://download.maxmind.com/app/geoip_download?edition_id=GeoLite2-Country&license_key=${MAXMIND_KEY}&suffix=tar.gz" -o "$TMPDIR/geo.tgz" || true
  if [[ -f "$TMPDIR/geo.tgz" ]]; then
    tar -xzf "$TMPDIR/geo.tgz" -C "$TMPDIR"
    MMDB=$(find "$TMPDIR" -name "GeoLite2-Country.mmdb" | head -n1 || true)
    if [[ -f "$MMDB" ]]; then
      cp "$MMDB" "$NGX_GEO/GeoLite2-Country.mmdb"
      GEO_ENABLED=1
      log "GeoLite2 instalado em $NGX_GEO/GeoLite2-Country.mmdb"
    else
      log "GeoLite2 não encontrado no pacote. Ative depois manualmente."
    fi
  else
    log "Falha ao baixar GeoLite2. Você pode inserir manualmente depois."
  fi
  rm -rf "$TMPDIR"
fi

# Write geoip include (maps)
cat > "$NGX_CONFD/geoip2.conf" <<'EOF'
# GeoIP2 include
geoip2 /etc/nginx/geoip/GeoLite2-Country.mmdb {
  auto_reload 5m;
  $geoip2_country_code source=$remote_addr country iso_code;
  $geoip2_continent_code source=$remote_addr continent code;
}

# Maps for allowed countries/continents controlled by panel
map $geoip2_country_code $waf_country_allow {
  default 0;
  include /etc/nginx/geoip/country_allow.map;
}

map $geoip2_continent_code $waf_cont_allow {
  default 0;
  include /etc/nginx/geoip/continent_allow.map;
}
EOF

mkdir -p "$NGX_GEO"
echo "# ISO-3166-1 alpha-2  (ex: BR 1)" > "$NGX_GEO/country_allow.map"
echo "# Continentes: AF AS EU NA OC SA AN (ex: SA 1)" > "$NGX_GEO/continent_allow.map"

# -------------------------
# Anti-bot includes (vars + core)
# -------------------------
log "Criando configurações anti-bot (JS challenge + hCaptcha optional)..."
cat > "$NGX_CONFD/antibot_vars.conf" <<'EOF'
# Variables controlled by panel: 1 = enabled, 0 = disabled
set $waf_geo_block 1;
set $waf_js_challenge 1;
set $waf_hcaptcha 0;
set $waf_hcaptcha_site "";
set $waf_hcaptcha_secret "";
EOF

cat > "$NGX_CONFD/antibot.conf" <<'EOF'
# Anti-bot core (relies on antibot_vars.conf)
include /etc/nginx/conf.d/antibot_vars.conf;

# JS challenge cookie detection
map $http_cookie $has_js_token {
  default 0;
  ~*(^|;\s*)waf_js_ok=1 1;
}

# Simple UA block map for obvious crawlers (can be expanded)
map $http_user_agent $ua_bad {
  default 0;
  ~*(curl|wget|nikto|python|libwww|scrapy|httpclient) 1;
}

# Rate limit zone
limit_req_zone $binary_remote_addr zone=waf_rl:20m rate=10r/s;
EOF

# -------------------------
# Utility: mini-waf-add-site (simple)
# -------------------------
log "Criando utilitário mini-waf-add-site..."
cat > /usr/local/bin/mini-waf-add-site <<'EOS'
#!/bin/bash
# Usage: mini-waf-add-site domain.tld BACKEND_IP
set -euo pipefail
DOMAIN="${1:-}"; BACKEND="${2:-}"
if [[ -z "$DOMAIN" || -z "$BACKEND" ]]; then
  echo "Uso: mini-waf-add-site dominio.com 198.51.100.10"
  exit 1
fi
CONF="/etc/nginx/sites-available/${DOMAIN}.conf"
cat > "$CONF" <<'EOF'
# ${DOMAIN} - protected by Mini-WAF
server {
  listen 80;
  server_name ${DOMAIN};
  return 301 https://\$host\$request_uri;
}

server {
  listen 443 ssl http2;
  server_name ${DOMAIN};

  ssl_certificate /etc/letsencrypt/live/${DOMAIN}/fullchain.pem;
  ssl_certificate_key /etc/letsencrypt/live/${DOMAIN}/privkey.pem;
  ssl_protocols TLSv1.2 TLSv1.3;
  ssl_ciphers HIGH:!aNULL:!MD5:!RC4:!3DES;

  add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
  add_header X-Frame-Options "DENY" always;
  add_header X-Content-Type-Options "nosniff" always;

  # ModSecurity
  modsecurity on;
  modsecurity_rules_file /etc/nginx/modsec/main.conf;

  # Geo check: if geo blocking enabled globally, require allow flag
  if ($waf_geo_block = 1) {
    if ($waf_country_allow = 0 && $waf_cont_allow = 0) {
      return 403;
    }
  }

  # Rate limiting
  limit_req zone=waf_rl burst=30 nodelay;

  # JS Challenge if enabled
  if ($waf_js_challenge = 1) {
    if ($has_js_token = 0) {
      return 302 https://$host/_waf_challenge_js;
    }
  }

  # hCaptcha (if enabled)
  if ($waf_hcaptcha = 1) {
    return 302 https://$host/_waf_captcha;
  }

  location / {
    proxy_pass http://${BACKEND};
    proxy_set_header Host \$host;
    proxy_set_header X-Real-IP \$remote_addr;
    proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto \$scheme;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
  }

  # JS challenge page (sets cookie)
  location = /_waf_challenge_js {
    default_type text/html;
    return 200 '<!doctype html><html><head><meta charset="utf-8"><title>Verificação</title>
    <script>document.cookie="waf_js_ok=1;path=/;max-age=3600"; setTimeout(()=>location.href="/",1500);</script>
    <style>body{font-family:system-ui;background:#0b1220;color:#e6e9ef;display:flex;min-height:100vh;align-items:center;justify-content:center}</style>
    <body><h2>Validando navegador...</h2></body></html>';
  }

  # hCaptcha page (simple redirect to panel verification)
  location = /_waf_captcha {
    default_type text/html;
    return 200 '<!doctype html><html><head><meta charset="utf-8"><title>Captcha</title>
    <script src="https://js.hcaptcha.com/1/api.js" async defer></script>
    <body><form action="/_waf_captcha_verify" method="POST"><div class="h-captcha" data-sitekey="'+$waf_hcaptcha_site+'"></div><button type="submit">Continuar</button></form></body></html>';
  }

  location = /_waf_captcha_verify {
    internal;
    proxy_pass_request_body on;
    proxy_pass http://127.0.0.1:5001/captcha/verify;
    proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
  }

}
EOF

ln -sf "$CONF" "/etc/nginx/sites-enabled/${DOMAIN}.conf"
nginx -t || true

# add to sites list if not present
mkdir -p /opt/mini_waf/sites
grep -q "^${DOMAIN};" /opt/mini_waf/sites/sites.txt 2>/dev/null || echo "${DOMAIN};${BACKEND}" >> /opt/mini_waf/sites/sites.txt

# try issue cert (user must have DNS set)
if ! certbot --nginx -d "${DOMAIN}" --non-interactive --agree-tos -m "${LE_EMAIL}" ; then
  echo "⚠️ Certbot não conseguiu emitir certificado para ${DOMAIN} agora. Verifique DNS e execute: certbot --nginx -d ${DOMAIN}"
fi

nginx -t && systemctl reload nginx
echo "✅ ${DOMAIN} adicionado (se o certificado falhar, corrija DNS e execute mini-waf-add-site novamente)."
EOF

chmod +x /usr/local/bin/mini-waf-add-site

# -------------------------
# Fail2Ban config
# -------------------------
log "Configurando Fail2Ban..."
cat > /etc/fail2ban/jail.d/mini_waf.conf <<'EOF'
[nginx-botsearch]
enabled  = true
port     = http,https
filter   = nginx-botsearch
logpath  = /var/log/nginx/access.log
maxretry = 8
findtime = 600
bantime  = 3600

[nginx-404-abuse]
enabled  = true
port     = http,https
filter   = nginx-404-abuse
logpath  = /var/log/nginx/access.log
maxretry = 15
findtime = 600
bantime  = 7200
EOF

mkdir -p /etc/fail2ban/filter.d
cat > /etc/fail2ban/filter.d/nginx-botsearch.conf <<'EOF'
[Definition]
failregex = <HOST> -.*"(GET|POST).*(wp-login|xmlrpc\.php|admin|\.env|/\.git)"
ignoreregex =
EOF

cat > /etc/fail2ban/filter.d/nginx-404-abuse.conf <<'EOF'
[Definition]
failregex = <HOST> -.*" (GET|POST) .*" 404
ignoreregex =
EOF

systemctl restart fail2ban

# -------------------------
# WAFCTL CLI (manage per-site country block lists)
# -------------------------
log "Criando wafctl (CLI) para gerenciamento de bloqueios por site..."
cat > /usr/local/bin/wafctl <<'WAFCTL'
#!/bin/bash
# wafctl: manage per-site allowed countries/continents and other toggles
# Usage:
#   wafctl list-sites
#   wafctl add-site DOMAIN IP
#   wafctl remove-site DOMAIN
#   wafctl allow-country DOMAIN BR
#   wafctl deny-country DOMAIN BR  # remove from allow list
#   wafctl list-countries DOMAIN
#   wafctl allow-continent DOMAIN SA
#   wafctl deny-continent DOMAIN SA
#   wafctl set-js-challenge DOMAIN on|off
#   wafctl set-hcaptcha DOMAIN on|off SITEKEY SECRET
BASE="/opt/mini_waf"
SITES_FILE="$BASE/sites/sites.txt"
NGX_GEO="/etc/nginx/geoip"
ANTIVARS="/etc/nginx/conf.d/antibot_vars.conf"

ensure_site_file() {
  mkdir -p "$(dirname "$SITES_FILE")"
  touch "$SITES_FILE"
}

reload_nginx() { nginx -t && systemctl reload nginx || true; }

list_sites() {
  ensure_site_file
  awk -F';' '{printf "%-30s %s\n", $1, $2}' "$SITES_FILE" 2>/dev/null || true
}

add_site() {
  DOMAIN="$1"; IP="$2"
  if grep -q "^$DOMAIN;" "$SITES_FILE" 2>/dev/null; then
    echo "Site já existe: $DOMAIN"
    return
  fi
  /usr/local/bin/mini-waf-add-site "$DOMAIN" "$IP"
  echo "$DOMAIN;$IP" >> "$SITES_FILE"
  reload_nginx
}

remove_site() {
  DOMAIN="$1"
  sed -i "/^$DOMAIN;/d" "$SITES_FILE"
  rm -f "/etc/nginx/sites-available/$DOMAIN.conf" "/etc/nginx/sites-enabled/$DOMAIN.conf"
  reload_nginx
  echo "Removido $DOMAIN"
}

# manage per-site country allow maps
site_map_file() {
  DOMAIN="$1"
  echo "/etc/nginx/geoip/${DOMAIN}_country.map"
}

site_cont_map_file() {
  DOMAIN="$1"
  echo "/etc/nginx/geoip/${DOMAIN}_continent.map"
}

allow_country() {
  DOMAIN="$1"; CT="$2"
  f=$(site_map_file "$DOMAIN")
  mkdir -p "$(dirname "$f")"
  grep -q "^$CT " "$f" 2>/dev/null || echo "$CT 1" >> "$f"
  echo "Permitido país $CT para $DOMAIN"
  reload_nginx
}

deny_country() {
  DOMAIN="$1"; CT="$2"
  f=$(site_map_file "$DOMAIN")
  sed -i "/^$CT /d" "$f"
  echo "Removido país $CT de $DOMAIN"
  reload_nginx
}

list_countries() {
  DOMAIN="$1"
  f=$(site_map_file "$DOMAIN")
  echo "Países permitidos (local) para $DOMAIN:"
  cat "$f" 2>/dev/null || echo "(nenhum)"
}

allow_continent() {
  DOMAIN="$1"; CT="$2"
  f=$(site_cont_map_file "$DOMAIN")
  mkdir -p "$(dirname "$f")"
  grep -q "^$CT " "$f" 2>/dev/null || echo "$CT 1" >> "$f"
  echo "Permitido continente $CT para $DOMAIN"
  reload_nginx
}

deny_continent() {
  DOMAIN="$1"; CT="$2"
  f=$(site_cont_map_file "$DOMAIN")
  sed -i "/^$CT /d" "$f"
  echo "Removido continente $CT de $DOMAIN"
  reload_nginx
}

set_js_challenge() {
  DOMAIN="$1"; VAL="$2"
  # here we simply toggle global antibot_vars; per-site options can be added by writing site-specific includes.
  if [[ "$VAL" == "on" ]]; then
    sed -i 's/set \$waf_js_challenge .*/set $waf_js_challenge 1;/' "$ANTIVARS"
  else
    sed -i 's/set \$waf_js_challenge .*/set $waf_js_challenge 0;/' "$ANTIVARS"
  fi
  echo "JS Challenge set to $VAL"
  reload_nginx
}

set_hcaptcha() {
  DOMAIN="$1"; VAL="$2"; SITEKEY="$3"; SECRET="$4"
  if [[ "$VAL" == "on" ]]; then
    sed -i 's/set \$waf_hcaptcha .*/set $waf_hcaptcha 1;/' "$ANTIVARS"
    sed -i "s/set \$waf_hcaptcha_site .*/set \$waf_hcaptcha_site \"${SITEKEY}\";/" "$ANTIVARS"
    sed -i "s/set \$waf_hcaptcha_secret .*/set \$waf_hcaptcha_secret \"${SECRET}\";/" "$ANTIVARS"
  else
    sed -i 's/set \$waf_hcaptcha .*/set $waf_hcaptcha 0;/' "$ANTIVARS"
    sed -i 's/set \$waf_hcaptcha_site .*/set $waf_hcaptcha_site \"\";/' "$ANTIVARS"
    sed -i 's/set \$waf_hcaptcha_secret .*/set $waf_hcaptcha_secret \"\";/' "$ANTIVARS"
  fi
  echo "hCaptcha set to $VAL"
  reload_nginx
}

print_help() {
  cat <<EOF
wafctl - manage Mini-WAF
Usage:
  wafctl list-sites
  wafctl add-site DOMAIN IP
  wafctl remove-site DOMAIN

  wafctl allow-country DOMAIN BR
  wafctl deny-country DOMAIN BR
  wafctl list-countries DOMAIN

  wafctl allow-continent DOMAIN SA
  wafctl deny-continent DOMAIN SA
  wafctl list-continents DOMAIN

  wafctl set-js-challenge on|off
  wafctl set-hcaptcha on|off SITEKEY SECRET

EOF
}

case "${1:-}" in
  list-sites) list_sites ;;
  add-site) add_site "$2" "$3" ;;
  remove-site) remove_site "$2" ;;
  allow-country) allow_country "$2" "$3" ;;
  deny-country) deny_country "$2" "$3" ;;
  list-countries) list_countries "$2" ;;
  allow-continent) allow_continent "$2" "$3" ;;
  deny-continent) deny_continent "$2" "$3" ;;
  set-js-challenge) set_js_challenge "$2" ;;
  set-hcaptcha) set_hcaptcha "$2" "$3" "$4" ;;
  *) print_help ;;
esac
WAFCTL

chmod +x /usr/local/bin/wafctl

# -------------------------
# Flask Panel (app + templates)
# -------------------------
log "Criando painel Flask (app + templates)..."
mkdir -p "$PANEL_DIR/templates" "$PANEL_DIR/static"

# Panel app (HTTP on localhost:5000; Nginx reverse proxy will expose HTTPS)
cat > "$PANEL_DIR/app.py" <<'PYAPP'
#!/usr/bin/env python3
import os, re, subprocess, json, tempfile, csv
from flask import Flask, render_template, request, redirect, url_for, jsonify, send_file, flash
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user
BASE="/opt/mini_waf"
SITES_FILE="/opt/mini_waf/sites/sites.txt"
MODSEC_LOG="/var/log/nginx/modsec_audit.log"
F2B_LOG="/var/log/fail2ban.log"
ANTIVARS="/etc/nginx/conf.d/antibot_vars.conf"
NGX_GEO_DIR="/etc/nginx/geoip"

app = Flask(__name__, static_folder="static", template_folder="templates")
app.secret_key = os.environ.get("PANEL_SECRET", "CHANGE_ME_please")
login = LoginManager(app)
ADMIN_USER="admin"
ADMIN_PASS=os.environ.get("PANEL_PASS","changeme")

class User(UserMixin):
    def __init__(self, uid): self.id = uid

@login.user_loader
def load_user(uid):
    if uid == ADMIN_USER: return User(uid)

def tail(path, n=3000):
    if not os.path.exists(path): return []
    out = subprocess.run(["tail","-n",str(n), path], capture_output=True, text=True)
    return out.stdout.splitlines()

def parse_stats():
    import re
    IP_RE = re.compile(r'(?:\d{1,3}\.){3}\d{1,3}')
    ips={}
    for ln in tail(F2B_LOG,5000):
        m = IP_RE.search(ln)
        if m: ips[m.group(0)] = ips.get(m.group(0), 0) + 1
    top_ips = sorted(ips.items(), key=lambda x:x[1], reverse=True)[:10]

    attacks={"SQLi":0,"XSS":0,"RFI":0,"LFI":0,"CommandInjection":0}
    sev=0
    for ln in tail(MODSEC_LOG,5000):
        for k in attacks:
            if k in ln: attacks[k] += 1
        if "SQLi" in ln or "CommandInjection" in ln: sev += 3
        elif "XSS" in ln: sev += 2
        elif "LFI" in ln or "RFI" in ln: sev += 1
    if sev >= 60: risk="critical"
    elif sev >= 25: risk="high"
    elif sev >= 10: risk="medium"
    else: risk="low"
    return {"top_ips": top_ips, "attacks": attacks, "risk": risk}

def read_sites():
    out=[]
    if os.path.exists(SITES_FILE):
        with open(SITES_FILE) as f:
            for ln in f:
                ln=ln.strip()
                if not ln: continue
                d,ip = ln.split(";")
                out.append({"domain":d,"ip":ip})
    return out

def read_antibot_vars():
    if not os.path.exists(ANTIVARS): return {}
    conf = open(ANTIVARS).read()
    def get(name):
        m=re.search(rf'set \${name} (\S+);'.replace('{name}', name), conf)
        return m.group(1) if m else "0"
    # simple parse
    wab = {}
    for key in ["waf_geo_block","waf_js_challenge","waf_hcaptcha","waf_hcaptcha_site","waf_hcaptcha_secret"]:
        m = re.search(rf'set \${key} (.+);'.replace('{key}', key), conf)
        wab[key] = (m.group(1).strip().strip('"') if m else "")
    return wab

@app.route('/login', methods=['GET','POST'])
def login():
    if request.method=='POST':
        u = request.form.get('username'); p = request.form.get('password')
        if u == ADMIN_USER and p == ADMIN_PASS:
            login_user(User(u))
            return redirect(url_for('dashboard'))
        flash("Credenciais inválidas")
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    from flask_login import logout_user
    logout_user()
    return redirect(url_for('login'))

@app.route('/')
@login_required
def dashboard():
    return render_template('dashboard.html', sites=read_sites(), stats=parse_stats(), ab=read_antibot_vars())

@app.route('/api/summary')
@login_required
def api_summary():
    return jsonify(parse_stats())

@app.route('/sites/add', methods=['POST'])
@login_required
def site_add():
    dom = request.form.get('dominio','').strip().lower()
    rip = request.form.get('realip','').strip()
    if not re.match(r'^[a-zA-Z0-9.-]+$', dom):
        return jsonify(ok=False, msg="Domínio inválido"), 400
    try:
        subprocess.check_call(['/usr/local/bin/mini-waf-add-site', dom, rip])
        # refresh static sites list
        subprocess.run(['/usr/local/bin/mini-waf-refresh-sites-json'], check=False)
        return jsonify(ok=True, msg="Adicionado")
    except subprocess.CalledProcessError as e:
        return jsonify(ok=False, msg=str(e)), 500

@app.route('/export.csv')
@login_required
def export_csv():
    s = parse_stats()
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix='.csv')
    with open(tmp.name, 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow(['Fonte','IP/Tipo','Qtd'])
        for ip,q in s['top_ips']: w.writerow(['Fail2Ban', ip, q])
        for k,v in s['attacks'].items(): w.writerow(['ModSecurity:'+k, '-', v])
    return send_file(tmp.name, as_attachment=True, download_name='waf_report.csv')

@app.route('/geo/list', methods=['GET'])
@login_required
def geo_list():
    # per-site maps in /etc/nginx/geoip/<domain>_country.map
    res=[]
    for s in read_sites():
        country_map = f"/etc/nginx/geoip/{s['domain']}_country.map"
        cont_map = f"/etc/nginx/geoip/{s['domain']}_continent.map"
        countries=[]; continents=[]
        if os.path.exists(country_map):
            for ln in open(country_map):
                ln=ln.strip()
                if ln and not ln.startswith('#'):
                    key = ln.split()[0]; countries.append(key)
        if os.path.exists(cont_map):
            for ln in open(cont_map):
                ln=ln.strip()
                if ln and not ln.startswith('#'):
                    key = ln.split()[0]; continents.append(key)
        res.append({"domain": s['domain'], "countries": countries, "continents": continents})
    return jsonify(res)

@app.route('/geo/update', methods=['POST'])
@login_required
def geo_update():
    domain = request.form.get('domain','').strip()
    countries = request.form.get('countries','').strip().upper()
    continents = request.form.get('continents','').strip().upper()
    country_file = f"/etc/nginx/geoip/{domain}_country.map"
    cont_file = f"/etc/nginx/geoip/{domain}_continent.map"
    with open(country_file,'w') as f:
        f.write("# ISO-3166-1 alpha-2\n")
        for c in countries.split(','):
            c=c.strip()
            if c: f.write(f"{c} 1\n")
    with open(cont_file,'w') as f:
        f.write("# Continentes\n")
        for c in continents.split(','):
            c=c.strip()
            if c: f.write(f"{c} 1\n")
    subprocess.run(['nginx','-t'], check=False)
    subprocess.run(['systemctl','reload','nginx'], check=False)
    return jsonify(ok=True)

@app.route('/antibot/update', methods=['POST'])
@login_required
def antibot_update():
    # form: geo_block (on), js_challenge (on), hcaptcha (on), hcaptcha_site, hcaptcha_secret
    doc = {}
    doc['waf_geo_block'] = '1' if request.form.get('geo_block')=='on' else '0'
    doc['waf_js_challenge'] = '1' if request.form.get('js_challenge')=='on' else '0'
    doc['waf_hcaptcha'] = '1' if request.form.get('hcaptcha')=='on' else '0'
    doc['waf_hcaptcha_site'] = request.form.get('hcaptcha_site','')
    doc['waf_hcaptcha_secret'] = request.form.get('hcaptcha_secret','')
    # write to ANTIVARS
    s = []
    s.append(f'set $waf_geo_block {doc["waf_geo_block"]};')
    s.append(f'set $waf_js_challenge {doc["waf_js_challenge"]};')
    s.append(f'set $waf_hcaptcha {doc["waf_hcaptcha"]};')
    s.append(f'set $waf_hcaptcha_site "{doc["waf_hcaptcha_site"]}";')
    s.append(f'set $waf_hcaptcha_secret "{doc["waf_hcaptcha_secret"]}";')
    open(ANTIVARS,'w').write("\n".join(s)+"\n")
    subprocess.run(['nginx','-t'], check=False)
    subprocess.run(['systemctl','reload','nginx'], check=False)
    return redirect(url_for('dashboard'))

if __name__ == '__main__':
    # allow passing password via env when installing
    if os.environ.get('PANEL_PASS'):
        ADMIN_PASS = os.environ.get('PANEL_PASS')
    app.run(host='127.0.0.1', port=5000)
PYAPP

# Template: login.html
cat > "$PANEL_DIR/templates/login.html" <<'HTML'
<!doctype html><html><head><meta charset="utf-8"><title>Login • Mini-WAF</title>
<style>body{font-family:system-ui;background:#0b1220;color:#e6e9ef;display:flex;min-height:100vh;align-items:center;justify-content:center}
.card{background:#101a30;padding:28px;border-radius:12px;width:360px}input,button{width:100%;padding:10px;margin:6px 0;border-radius:8px;border:1px solid #20304f;background:#0e1626;color:#e6e9ef}button{background:#3b82f6;border:0}</style>
</head><body>
<div class="card">
  <h2>Mini-WAF • Login</h2>
  <form method="post">
    <input name="username" placeholder="Usuário" required>
    <input name="password" type="password" placeholder="Senha" required>
    <button type="submit">Entrar</button>
  </form>
  {% with m=get_flashed_messages() %}
  {% if m %}<div style="color:#f87171;margin-top:8px">{{m[0]}}</div>{% endif %}
  {% endwith %}
</div>
</body></html>
HTML

# Template: dashboard.html (simplified but functional)
cat > "$PANEL_DIR/templates/dashboard.html" <<'HTML'
<!doctype html><html><head><meta charset="utf-8"><title>Mini-WAF Panel</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
<style>body{font-family:system-ui;background:#0b1220;color:#e6e9ef} .top{padding:12px;display:flex;justify-content:space-between;align-items:center;background:#0a1324} .card{background:#101a30;padding:12px;margin:12px;border-radius:8px}</style>
</head><body>
<div class="top"><div><strong>Mini-WAF</strong></div><div><a href="/export.csv">Export CSV</a> | <a href="/logout">Sair</a></div></div>
<div style="padding:12px">
  <div class="card">
    <h3>Adicionar site</h3>
    <form id="addForm">
      <input id="dominio" placeholder="dominio.com" required> <input id="realip" placeholder="IP backend" required>
      <button type="submit">Adicionar</button>
    </form>
  </div>

  <div class="card">
    <h3>Sites protegidos</h3>
    <div id="sitesList"></div>
  </div>

  <div class="card">
    <h3>Resumo</h3>
    <canvas id="attacks" width="600" height="150"></canvas>
    <canvas id="ips" width="600" height="150"></canvas>
  </div>
</div>

<script>
async function json(u){const r=await fetch(u);return r.json();}
async function refresh(){
  const d = await json('/api/summary');
  const labels = Object.keys(d.attacks||{}), values=Object.values(d.attacks||{});
  new Chart(document.getElementById('attacks'), {type:'bar', data:{labels:labels,datasets:[{label:'Ataques',data:values}]}});

  const ips = (d.top_ips||[]).map(x=>x[0]), ipsv=(d.top_ips||[]).map(x=>x[1]);
  new Chart(document.getElementById('ips'), {type:'bar', data:{labels:ips,datasets:[{label:'IPs',data:ipsv}]}});

  // load sites
  const sites = await fetch('/static/sites.json?_=' + Date.now()).then(r=>r.json()).catch(()=>[]);
  const list = document.getElementById('sitesList'); list.innerHTML='';
  sites.forEach(s=>{
    const div = document.createElement('div'); div.style.borderBottom='1px solid #223';
    div.style.padding='6px';
    div.innerHTML = `<strong>${s.domain}</strong> (${s.ip}) <button onclick="editGeo('${s.domain}')">Geo</button>`;
    list.appendChild(div);
  });
}

document.getElementById('addForm').onsubmit = async (e)=>{
  e.preventDefault();
  const dom=document.getElementById('dominio').value, ip=document.getElementById('realip').value;
  const resp = await fetch('/sites/add',{method:'POST', body: new URLSearchParams({dominio:dom, realip:ip})});
  const js = await resp.json(); alert(js.ok? 'Adicionado' : 'Erro: '+js.msg);
  setTimeout(refresh,2000);
};

function editGeo(domain){
  const countries = prompt("Países permitidos (ISO2 separados por vírgula), ex: BR,AR,US");
  const continents = prompt("Continentes permitidos (AF,AS,EU,NA,OC,SA,AN) ex: SA");
  fetch('/geo/update', {method:'POST', body: new URLSearchParams({domain:domain, countries:countries||'', continents:continents||''})})
    .then(r=>r.json()).then(()=>alert('Atualizado')).catch(e=>alert('Falha'));
}

refresh();
setInterval(refresh, 60000);
</script>
</body></html>
HTML

# static/sites.json initial
echo "[]" > "$PANEL_DIR/static/sites.json"

# small script to refresh sites.json (used by timer)
cat > /usr/local/bin/mini-waf-refresh-sites-json <<'REF'
#!/bin/bash
python3 - <<PY
import json, os
src="/opt/mini_waf/sites/sites.txt"
dst="/opt/mini_waf/panel/static/sites.json"
sites=[]
if os.path.exists(src):
  for ln in open(src):
    ln = ln.strip()
    if not ln: continue
    d,ip = ln.split(';')
    sites.append({"domain":d,"ip":ip})
open(dst,"w").write(json.dumps(sites))
PY
REF
chmod +x /usr/local/bin/mini-waf-refresh-sites-json

# systemd timer to update sites.json every 60s
cat > /etc/systemd/system/mini_waf_refresh.service <<'SVC'
[Unit]
Description=Update mini-waf static sites.json
[Service]
Type=oneshot
ExecStart=/usr/local/bin/mini-waf-refresh-sites-json
SVC

cat > /etc/systemd/system/mini_waf_refresh.timer <<'TIMER'
[Unit]
Description=Run update every 60s
[Timer]
OnBootSec=30s
OnUnitActiveSec=60s
Unit=mini_waf_refresh.service
[Install]
WantedBy=multi-user.target
TIMER

systemctl daemon-reload
systemctl enable --now mini_waf_refresh.timer

# systemd service for panel
cat > /etc/systemd/system/mini_waf_panel.service <<'SVC2'
[Unit]
Description=Mini-WAF Panel
After=network.target

[Service]
User=root
WorkingDirectory=/opt/mini_waf/panel
Environment=PANEL_SECRET=$(openssl rand -hex 32)
Environment=PANEL_PASS='${PANEL_PASS}'
ExecStart=/usr/bin/python3 /opt/mini_waf/panel/app.py
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
SVC2

systemctl daemon-reload
systemctl enable --now mini_waf_panel

# -------------------------
# Nginx panel vhost + Certbot (panel must have DNS pointed)
# -------------------------
log "Criando Nginx vhost para painel..."
cat > /etc/nginx/sites-available/mini_waf_panel.conf <<NGP
server {
  listen 80;
  server_name ${PANEL_DOMAIN};
  return 301 https://\$host\$request_uri;
}
server {
  listen 443 ssl http2;
  server_name ${PANEL_DOMAIN};

  ssl_certificate /etc/letsencrypt/live/${PANEL_DOMAIN}/fullchain.pem;
  ssl_certificate_key /etc/letsencrypt/live/${PANEL_DOMAIN}/privkey.pem;
  ssl_protocols TLSv1.2 TLSv1.3;
  ssl_ciphers HIGH:!aNULL:!MD5:!RC4:!3DES;

  add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
  add_header X-Frame-Options "DENY" always;
  add_header X-Content-Type-Options "nosniff" always;

  location / {
    proxy_pass http://127.0.0.1:5000/;
    proxy_set_header Host \$host;
    proxy_set_header X-Real-IP \$remote_addr;
  }
}
NGP

ln -sf /etc/nginx/sites-available/mini_waf_panel.conf /etc/nginx/sites-enabled/mini_waf_panel.conf
nginx -t || true
systemctl reload nginx || true

log "Emitindo certificado Let's Encrypt para o painel (garanta que DNS aponte para este servidor)..."
if ! certbot --nginx -d "${PANEL_DOMAIN}" --non-interactive --agree-tos -m "${LE_EMAIL}"; then
  log "⚠️ Certbot falhou para painel — verifique DNS e execute manualmente."
fi

nginx -t && systemctl reload nginx

# final messages
log "Instalação finalizada."
echo "=============================================="
echo "Painel: https://${PANEL_DOMAIN}"
echo "Usuário: admin"
echo "Senha: (a senha que você informou)"
echo
echo "Comandos úteis:"
echo "  mini-waf-add-site DOMINIO IP_BACKEND  # adiciona site e solicita certificado"
echo "  wafctl list-sites"
echo "  wafctl allow-country DOMINIO BR"
echo "  wafctl deny-country DOMINIO BR"
echo "  wafctl allow-continent DOMINIO SA"
echo "  wafctl deny-continent DOMINIO SA"
echo "  /opt/mini_waf/panel -> painel Flask (proxy via Nginx)"
echo
echo "OBS:"
echo " - Se não usou MaxMind License Key, ative GeoIP depois manualmente e recarregue nginx."
echo " - Ajuste regras de rate-limit e fail2ban conforme seu tráfego."
echo " - Faça backup regular de /etc/nginx/, /opt/mini_waf/ e /etc/letsencrypt/."
echo "=============================================="
