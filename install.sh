#!/usr/bin/env bash
# Installer FT SSH SlowDNS untuk VPS ber-IP publik (Ubuntu 22.04+ / Debian 12+, x86_64/arm64).
# Tunnel DNS (UDP 53) -> OpenSSH lokal port 22, plus panel akun SSH & pilihan QType.
#   bash install.sh [--domain vpn.contoh.com] [--ns ns-vpn.contoh.com]
#                   [--admin admin] [--ssh-port 22] [--qtype TXT] [--panel-port 443]
#                   [--mode both] [--letsencrypt]
# Mode: ssh = tunnel ke SSH saja, vpn = TUN (VPN penuh), both = keduanya.
# Menjalankan installer lagi berfungsi sebagai update (akun & login tetap).
set -Eeuo pipefail

RELEASE="@VERSION@"
BUNDLE_SHA256="@BUNDLE_SHA256@"
REPO="bangbung2/ftssh-slowdns"
LIB=/usr/local/lib/ftssh
ETC=/etc/ftssh

say() { printf '\n==> %s\n' "$*"; }
warn() { printf 'PERINGATAN: %s\n' "$*" >&2; }
die() { printf 'Gagal: %s\n' "$*" >&2; exit 1; }
trap 'echo "Instalasi berhenti di baris $LINENO. Aman untuk dijalankan ulang." >&2' ERR

DOMAIN=${DOMAIN:-} NS_DOMAIN=${NS_DOMAIN:-} ADMIN=${ADMIN:-admin}
SSH_PORT=${SSH_PORT:-22} QTYPE=${QTYPE:-TXT} PANEL_PORT=${PANEL_PORT:-443} MODE=${MODE:-}
LETSENCRYPT=0
while [ $# -gt 0 ]; do
  case "$1" in
    --domain) DOMAIN=${2:?}; shift 2 ;;
    --ns) NS_DOMAIN=${2:?}; shift 2 ;;
    --admin) ADMIN=${2:?}; shift 2 ;;
    --ssh-port) SSH_PORT=${2:?}; shift 2 ;;
    --qtype) QTYPE=${2:?}; shift 2 ;;
    --panel-port) PANEL_PORT=${2:?}; shift 2 ;;
    --mode) MODE=${2:?}; shift 2 ;;
    --letsencrypt) LETSENCRYPT=1; shift ;;
    *) die "opsi tidak dikenal: $1" ;;
  esac
done

[ "$(id -u)" = 0 ] || die "jalankan sebagai root"
case "$(uname -m)" in x86_64|aarch64) ;; *) die "hanya mendukung x86_64/arm64" ;; esac
[ -d /run/systemd/system ] || die "butuh systemd"
. /etc/os-release
case "$ID:${VERSION_ID%%.*}" in
  ubuntu:2[2-9]|debian:1[2-9]) ;;
  *) die "butuh Ubuntu 22.04+ atau Debian 12+ (terdeteksi $PRETTY_NAME)" ;;
esac
[[ $SSH_PORT =~ ^[0-9]+$ ]] && [ "$SSH_PORT" -ge 1 ] && [ "$SSH_PORT" -le 65535 ] || die "ssh-port tidak valid"
[[ $PANEL_PORT =~ ^[0-9]+$ ]] && [ "$PANEL_PORT" -ge 100 ] || die "panel-port tidak valid"
QTYPE=$(printf '%s' "$QTYPE" | tr '[:lower:]' '[:upper:]')
MODE=${MODE,,}

old() { [ ! -f "$ETC/config.json" ] || python3 -c 'import json,sys;print(json.load(open("/etc/ftssh/config.json")).get(sys.argv[1],""))' "$1"; }
[ -n "$DOMAIN" ] || DOMAIN=$(old domain)
[ -n "$NS_DOMAIN" ] || NS_DOMAIN=$(old ns_domain)
if [ -z "$DOMAIN" ] || [ -z "$NS_DOMAIN" ]; then
  [ -t 0 ] || die "domain & ns wajib: --domain ... --ns ..."
  read -rp "Domain (record A ke IP VPS ini): " DOMAIN </dev/tty
  read -rp "Domain NS tunnel (delegasi ke domain utama): " NS_DOMAIN </dev/tty
fi
DOMAIN=${DOMAIN,,} NS_DOMAIN=${NS_DOMAIN,,}
RE='^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$'
[[ $DOMAIN =~ $RE ]] || die "domain tidak valid: $DOMAIN"
[[ $NS_DOMAIN =~ $RE ]] || die "domain NS tidak valid: $NS_DOMAIN"
[ "$DOMAIN" != "$NS_DOMAIN" ] || die "domain NS harus berbeda dari domain utama"

ARCH=$(uname -m); [ "$ARCH" = x86_64 ] && ARCH=linux-amd64 || ARCH=linux-arm64
LISTEN_IP=$(ip -4 route get 1.1.1.1 | grep -oP 'src \K[0-9.]+')
PUBLIC_IP=$(curl -4fsS -m 10 https://api.ipify.org || echo "$LISTEN_IP")

owner() { ss -Hlntp "sport = :$1" 2>/dev/null | { grep -oP 'users:\(\("\K[^"]+' || true; } | sort -u | tr '\n' ' '; }
o=$(owner "$PANEL_PORT"); [ -z "${o// /}" ] || [ "$o" = "python3 " ] || case "$o" in *ftssh*) ;; *) die "port TCP $PANEL_PORT dipakai oleh $o- hentikan dulu" ;; esac
if ! systemctl is-active -q ftssh-server 2>/dev/null; then
  for a in $(ss -Hlnu 2>/dev/null | awk '{print $4}' | grep -E ":53$" || true); do
    case "$a" in 0.0.0.0:*|\*:*|"$LISTEN_IP":*|"127.0.0.1:53") [ "$a" = "127.0.0.1:53" ] || die "port UDP 53 sudah dipakai ($a)" ;; esac
  done
fi

say "Memasang paket"
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a
[ -n "$MODE" ] || MODE=$(old mode)
[ -n "$MODE" ] || MODE=both
case "$MODE" in ssh|vpn|both) ;; *) die "mode harus ssh, vpn, atau both" ;; esac
apt-get -o DPkg::Lock::Timeout=300 update -qq
apt-get -o DPkg::Lock::Timeout=300 install -y -qq --no-install-recommends \
  openssh-server sudo python3 openssl curl ca-certificates iproute2 procps passwd iptables >/dev/null </dev/null
[ "$LETSENCRYPT" = 1 ] && apt-get -o DPkg::Lock::Timeout=300 install -y -qq --no-install-recommends certbot >/dev/null </dev/null || true

RES=$(getent ahostsv4 "$DOMAIN" | awk 'NR==1{print $1}' || true)
[ "$RES" = "$PUBLIC_IP" ] || warn "$DOMAIN mengarah ke '${RES:-tidak ada}', bukan $PUBLIC_IP. Periksa record A (DNS only, tanpa proxy)."

WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
SRC=$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || true)
if [ ! -f "$SRC/bin/ftssh-server-$ARCH" ]; then
  [ "${#BUNDLE_SHA256}" = 64 ] || die "unduh install.sh dari rilis (https://github.com/$REPO/releases) atau jalankan dari folder hasil build-release"
  say "Mengunduh ftssh-slowdns $RELEASE"
  curl -fL --retry 3 -sS -o "$WORK/b.tgz" "https://github.com/$REPO/releases/download/v$RELEASE/ftssh-slowdns-$RELEASE.tar.gz"
  echo "$BUNDLE_SHA256  $WORK/b.tgz" | sha256sum -c --quiet || die "checksum paket tidak cocok"
  tar xzf "$WORK/b.tgz" -C "$WORK" --no-same-owner
  SRC="$WORK/ftssh-slowdns-$RELEASE"
fi
RELEASE=$(cat "$SRC/VERSION")
[ -f "$SRC/bin/ftssh-server-$ARCH" ] || die "binary server untuk $ARCH tidak ada di paket"

# Validasi QType awal terhadap katalog.
python3 - "$SRC/qtypes.json" "$QTYPE" <<'P' || die "QType awal tidak dikenal"
import json, sys
names = {r["name"].upper() for r in json.load(open(sys.argv[1]))}
sys.exit(0 if sys.argv[2].upper() in names else 1)
P

say "Memasang file"
id ftssh >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin ftssh
install -d -m 755 "$LIB" "$LIB/bin" "$LIB/panel" "$LIB/panel/static"
install -d -m 750 -o ftssh -g ftssh "$ETC" "$ETC/panel-tls"
install -m 755 "$SRC/bin/ftssh-server-$ARCH" "$LIB/bin/ftssh-server.new"; mv -f "$LIB/bin/ftssh-server.new" "$LIB/bin/ftssh-server"
install -m 755 "$SRC/bin/ftssh-client-$ARCH" "$LIB/bin/ftssh-client.new"; mv -f "$LIB/bin/ftssh-client.new" "$LIB/bin/ftssh-client"
install -m 755 "$LIB/bin/ftssh-client" /usr/local/bin/ftssh-client
install -m 644 "$SRC/panel/ftssh_panel.py" "$LIB/panel/"
install -m 644 "$SRC"/panel/static/* "$LIB/panel/static/"
install -m 644 "$SRC/qtypes.json" "$LIB/qtypes.json"
install -m 644 "$SRC/qtypes.json" "$ETC/qtypes.json"
install -m 755 "$SRC/scripts/ftssh" /usr/local/bin/ftssh
install -m 755 "$SRC/scripts/usermgr" "$LIB/usermgr"
install -m 755 "$SRC/scripts/run-server.sh" "$LIB/run-server.sh"
install -m 755 "$SRC/scripts/tun-setup.sh" "$LIB/tun-setup.sh"
install -m 644 "$SRC"/templates/ftssh-server.service "$SRC"/templates/ftssh-panel.service "$SRC"/templates/ftssh-tun.service /etc/systemd/system/
install -m 440 "$SRC/templates/ftssh-sudoers" /etc/sudoers.d/ftssh-usermgr
visudo -cf /etc/sudoers.d/ftssh-usermgr >/dev/null || die "sudoers tidak valid"

say "Konfigurasi SSH port $SSH_PORT"
install -d -m 755 /etc/ssh/sshd_config.d
printf 'Port %s\n' "$SSH_PORT" > /etc/ssh/sshd_config.d/99-ftssh.conf
systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null || true

OLD_ALLOWED=$(old allowed_qtypes | tr -d "[]'" | tr ',' ' ')
OLD_TOKEN=$(old tunnel_token)
export DOMAIN NS_DOMAIN LISTEN_IP PUBLIC_IP SSH_PORT PANEL_PORT QTYPE RELEASE OLD_ALLOWED OLD_TOKEN MODE
(umask 077; python3 - <<'P'
import json, os, secrets
e = os.environ
qtypes = json.load(open("/usr/local/lib/ftssh/qtypes.json"))
names = {q["name"].upper(): q["name"] for q in qtypes}
recommended = [q["name"] for q in qtypes if q["tier"] == "recommended"]
allowed = []
for n in (e.get("OLD_ALLOWED", "").split() or recommended):
    if n.upper() in names and names[n.upper()] not in allowed:
        allowed.append(names[n.upper()])
if e["QTYPE"] not in allowed:
    allowed.append(e["QTYPE"])
token = (e.get("OLD_TOKEN", "") or "").strip().lower()
if not token and e.get("MODE") in ("vpn", "both"):
    token = secrets.token_hex(16)
json.dump({
    "domain": e["DOMAIN"], "ns_domain": e["NS_DOMAIN"],
    "listen_ip": e["LISTEN_IP"], "public_ip": e["PUBLIC_IP"],
    "ssh_port": int(e["SSH_PORT"]), "panel_port": int(e["PANEL_PORT"]),
    "panel_bind_ip": "0.0.0.0",
    "panel_cert": "/etc/ftssh/panel-tls/cert.pem",
    "panel_key": "/etc/ftssh/panel-tls/key.pem",
    "status_file": "/run/ftssh/status.json",
    "usermgr": "/usr/local/lib/ftssh/usermgr",
    "mode": e["MODE"], "tunnel_token": token,
    "default_qtype": e["QTYPE"], "allowed_qtypes": allowed,
    "version": e["RELEASE"],
}, open("/etc/ftssh/config.json", "w"), indent=1)
lines = [
    f"FTSSH_DOMAIN={e['DOMAIN']}",
    f"FTSSH_NS_DOMAIN={e['NS_DOMAIN']}",
    f"FTSSH_SSH_PORT={e['SSH_PORT']}",
    "FTSSH_MODES=" + e["MODE"],
    "FTSSH_TUNNEL_TOKEN=" + token,
    "FTSSH_ALLOWED_QTYPES=" + ",".join(allowed),
    f"FTSSH_DEFAULT_QTYPE={e['QTYPE']}",
    "FTSSH_STATUS_FILE=/run/ftssh/status.json",
]
open("/etc/ftssh/server.conf", "w").write("\n".join(lines) + "\n")
P
)
chown ftssh:ftssh "$ETC/config.json" "$ETC/server.conf" "$ETC/qtypes.json" 2>/dev/null || true

if [ ! -f "$ETC/panel-tls/cert.pem" ] || ! openssl x509 -in "$ETC/panel-tls/cert.pem" -noout -checkhost "$DOMAIN" 2>/dev/null | grep -q 'does match'; then
  (umask 077; openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
    -subj "/CN=$DOMAIN" -addext "subjectAltName=DNS:$DOMAIN,DNS:$NS_DOMAIN,IP:$PUBLIC_IP" \
    -keyout "$ETC/panel-tls/key.pem" -out "$ETC/panel-tls/cert.pem" 2>/dev/null)
  chown ftssh:ftssh "$ETC/panel-tls/key.pem" "$ETC/panel-tls/cert.pem" 2>/dev/null || true
  chmod 600 "$ETC/panel-tls/key.pem"; chmod 644 "$ETC/panel-tls/cert.pem"
fi

if command -v ufw >/dev/null && ufw status | grep '^Status: active' >/dev/null; then
  ufw allow "$SSH_PORT/tcp" >/dev/null
  ufw allow "$PANEL_PORT/tcp" >/dev/null
  ufw allow 53/udp >/dev/null
fi

say "Menjalankan service"
systemctl daemon-reload
if [ "$MODE" != ssh ]; then
  systemctl enable -q ftssh-tun || true
  systemctl restart ftssh-tun || warn "setup TUN gagal; mode VPN tidak akan berfungsi sampai teratasi (periksa: journalctl -u ftssh-tun)"
fi
systemctl enable -q ftssh-server ftssh-panel
systemctl restart ftssh-server ftssh-panel
for s in ftssh-server ftssh-panel; do
  for _ in $(seq 20); do systemctl is-active -q "$s" && break; sleep 0.5; done
  systemctl is-active -q "$s" || { journalctl -n 30 --no-pager -u "$s" >&2; die "service $s tidak berjalan"; }
done

if [ "$LETSENCRYPT" = 1 ]; then
  say "Sertifikat Let's Encrypt"
  if ftssh cert >"$WORK/cert.log" 2>&1; then echo "Let's Encrypt aktif untuk panel."; else tail -5 "$WORK/cert.log" >&2; warn "Let's Encrypt gagal; panel tetap memakai sertifikat buatan sendiri. Ulangi nanti: ftssh cert"; fi
fi

NEWPW=""
as_panel() { runuser -u ftssh -- env FTSSH_ETC="$ETC" python3 -B "$LIB/panel/ftssh_panel.py" "$@"; }
if ! as_panel has-admin; then
  NEWPW=$(openssl rand -base64 18 | tr '+/' 'xy')
  printf '%s\n' "$NEWPW" | as_panel set-admin "$ADMIN" >/dev/null
fi
curl -kfsS -m 10 --resolve "$DOMAIN:$PANEL_PORT:127.0.0.1" "https://$DOMAIN:$PANEL_PORT/panel/" >/dev/null \
  || warn "panel belum merespons di https://$DOMAIN:$PANEL_PORT/panel/ (periksa: ftssh log)"

say "Selesai — FT SSH SlowDNS $RELEASE"
echo "Panel    : https://$DOMAIN:$PANEL_PORT/panel/"
if [ -n "$NEWPW" ]; then echo "Username: $ADMIN"; echo "Password: $NEWPW   (ditampilkan sekali, simpan sekarang)"; else echo "Login panel lama tetap berlaku. Lupa password: ftssh password"; fi
echo "Tunnel   : UDP 53 domain NS $NS_DOMAIN -> $DOMAIN (DNS only, tanpa proxy)"
echo "SSH VPS  : port $SSH_PORT (target tunnel di 127.0.0.1:$SSH_PORT)"
echo "QType    : default $QTYPE (ganti di panel atau: ftssh qtype MX)"
echo "Mode     : $MODE (APK: mode VPN langsung; token wajib bila terisi)"
TOKEN_OUT=$(old tunnel_token); [ -n "$TOKEN_OUT" ] && echo "Token    : $TOKEN_OUT   (salin ke APK; rotasi: ftssh token rotasi)"
echo "Client   : ftssh-client -server $PUBLIC_IP:53 -domain $NS_DOMAIN -qtype $QTYPE -listen 127.0.0.1:2222${TOKEN_OUT:+ -token $TOKEN_OUT}"
echo "           lalu: ssh -N -p 2222 USERNAME@127.0.0.1"
echo "Bantuan  : ftssh help"
