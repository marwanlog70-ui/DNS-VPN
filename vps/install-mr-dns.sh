#!/usr/bin/env bash
#
# install-mr-dns.sh -- installs/updates the MR DNS Tunnel server as an independent systemd
# service. Idempotent: safe to re-run. Does NOT touch SSH, Xray, V2Ray/VMess/Trojan configs,
# or any other service already on the box.
#
# Usage:
#   sudo ./install-mr-dns.sh --domain tun.example.com [--secret "..."] [--port 53] \
#        [--tun-client-ip 10.11.0.2] [--server-tun-ip 10.66.0.1/24] [--install-dir /opt/mr-dns]
#
# If --secret is omitted, a secure random one is generated and printed (and saved to
# /opt/mr-dns/secret.txt, root-only) -- copy it into the app's "Authentication Password / Secret".

set -euo pipefail

DOMAIN=""
SECRET=""
PORT=53
TUN_NAME="mrdns0"
TUN_CLIENT_IP="10.11.0.2"      # must match addAddress() in DnsVpnService.kt on the Android side
SERVER_TUN_CIDR="10.66.0.1/24"
INSTALL_DIR="/opt/mr-dns"
SERVICE_NAME="mr-dns"
WAN_IFACE=""

log()  { echo -e "\e[32m[mr-dns]\e[0m $*"; }
warn() { echo -e "\e[33m[mr-dns][warn]\e[0m $*"; }
die()  { echo -e "\e[31m[mr-dns][error]\e[0m $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain) DOMAIN="$2"; shift 2;;
    --secret) SECRET="$2"; shift 2;;
    --port) PORT="$2"; shift 2;;
    --tun-client-ip) TUN_CLIENT_IP="$2"; shift 2;;
    --server-tun-ip) SERVER_TUN_CIDR="$2"; shift 2;;
    --install-dir) INSTALL_DIR="$2"; shift 2;;
    --wan-iface) WAN_IFACE="$2"; shift 2;;
    -h|--help) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0;;
    *) die "unknown argument: $1";;
  esac
done

# ---------- 1. OS and root checks ----------
[[ $EUID -eq 0 ]] || die "run as root (sudo $0 ...)"
if [[ -r /etc/os-release ]]; then
  . /etc/os-release
  log "Detected OS: ${PRETTY_NAME:-unknown}"
  [[ "${ID:-}" == "ubuntu" || "${ID:-}" == "debian" ]] || warn "tested on Ubuntu/Debian; continuing anyway"
else
  warn "could not read /etc/os-release; continuing anyway"
fi

[[ -n "$DOMAIN" ]] || die "--domain is required, e.g. --domain tun.example.com"

if [[ -z "$SECRET" ]]; then
  SECRET="$(openssl rand -hex 24 2>/dev/null || head -c 32 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 32)"
  log "No --secret given: generated one (shown again at the end)."
fi

# ---------- 2. Dependencies ----------
log "Installing OS dependencies (python3, pip, iptables, iproute2, openssl)..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq python3 python3-venv python3-pip iproute2 iptables openssl ufw >/dev/null

log "Setting up an isolated Python venv at ${INSTALL_DIR}/venv (does not touch system/site packages)..."
mkdir -p "$INSTALL_DIR"
if [[ ! -d "$INSTALL_DIR/venv" ]]; then
  python3 -m venv "$INSTALL_DIR/venv"
fi
"$INSTALL_DIR/venv/bin/pip" install --quiet --upgrade pip >/dev/null
"$INSTALL_DIR/venv/bin/pip" install --quiet cryptography >/dev/null

# ---------- 3. Deploy server code ----------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ -f "$SCRIPT_DIR/mr_dns_server.py" ]] || die "mr_dns_server.py not found next to this script"
cp -f "$SCRIPT_DIR/mr_dns_server.py" "$INSTALL_DIR/mr_dns_server.py"
chmod 750 "$INSTALL_DIR/mr_dns_server.py"

# ---------- 4. Secret storage ----------
umask 077
echo -n "$SECRET" > "$INSTALL_DIR/secret.txt"
chmod 600 "$INSTALL_DIR/secret.txt"

# ---------- 5. IP forwarding (idempotent) ----------
log "Enabling IPv4 forwarding..."
if ! grep -qE '^net\.ipv4\.ip_forward\s*=\s*1' /etc/sysctl.d/99-mr-dns.conf 2>/dev/null; then
  echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/99-mr-dns.conf
fi
sysctl -p /etc/sysctl.d/99-mr-dns.conf >/dev/null

# ---------- 6. Detect WAN interface for NAT (idempotent, only used for our MASQUERADE rule) ----------
if [[ -z "$WAN_IFACE" ]]; then
  WAN_IFACE="$(ip route show default | awk '/default/ {print $5; exit}')"
fi
[[ -n "$WAN_IFACE" ]] || die "could not detect the WAN interface automatically; pass --wan-iface eth0"
log "Using WAN interface: $WAN_IFACE"

# ---------- 7. NAT / forwarding rules (idempotent: check-then-add, never flush existing rules) ----------
log "Configuring NAT for the MR DNS tunnel only (existing SSH/Xray iptables rules are left untouched)..."
iptables -t nat -C POSTROUTING -o "$WAN_IFACE" -s "${SERVER_TUN_CIDR}" -j MASQUERADE 2>/dev/null \
  || iptables -t nat -A POSTROUTING -o "$WAN_IFACE" -s "${SERVER_TUN_CIDR}" -j MASQUERADE
iptables -C FORWARD -i "$TUN_NAME" -o "$WAN_IFACE" -j ACCEPT 2>/dev/null \
  || iptables -A FORWARD -i "$TUN_NAME" -o "$WAN_IFACE" -j ACCEPT
iptables -C FORWARD -i "$WAN_IFACE" -o "$TUN_NAME" -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null \
  || iptables -A FORWARD -i "$WAN_IFACE" -o "$TUN_NAME" -m state --state RELATED,ESTABLISHED -j ACCEPT
# Persist rules across reboot without touching unrelated ones, using a dedicated restore file.
mkdir -p /etc/iptables
iptables-save > /etc/iptables/mr-dns-rules.v4.bak 2>/dev/null || true

# ---------- 8. Firewall (ufw) -- only opens 53/udp + 53/tcp, leaves everything else as-is ----------
if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then
  ufw allow 53/udp comment 'mr-dns' >/dev/null || true
  ufw allow 53/tcp comment 'mr-dns' >/dev/null || true
  log "ufw: opened 53/udp and 53/tcp (other rules untouched)"
else
  log "ufw not active -- skipping firewall changes (make sure 53/udp+tcp reach this host some other way)"
fi

# ---------- 9. TUN interface persistence note ----------
# The TUN device itself is created by mr_dns_server.py on startup (os.open /dev/net/tun + TUNSETIFF);
# we just need its address configured once the service brings it up. A small helper unit does that.
cat > "$INSTALL_DIR/configure-tun.sh" << EOF
#!/usr/bin/env bash
set -e
for i in \$(seq 1 20); do
  ip link show ${TUN_NAME} >/dev/null 2>&1 && break
  sleep 0.2
done
ip addr show dev ${TUN_NAME} | grep -q "${SERVER_TUN_CIDR}" || ip addr add ${SERVER_TUN_CIDR} dev ${TUN_NAME}
ip link set ${TUN_NAME} up
ip route show | grep -q "${TUN_CLIENT_IP}/32 dev ${TUN_NAME}" || ip route add ${TUN_CLIENT_IP}/32 dev ${TUN_NAME}
EOF
chmod +x "$INSTALL_DIR/configure-tun.sh"

# ---------- 10. systemd service (idempotent: rewritten each run, then reloaded) ----------
cat > "/etc/systemd/system/${SERVICE_NAME}.service" << EOF
[Unit]
Description=MR DNS Tunnel server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${INSTALL_DIR}/venv/bin/python3 ${INSTALL_DIR}/mr_dns_server.py \\
  --domain ${DOMAIN} --secret "\$(cat ${INSTALL_DIR}/secret.txt)" --port ${PORT} \\
  --tun-name ${TUN_NAME} --tun-client-ip ${TUN_CLIENT_IP}
ExecStartPost=${INSTALL_DIR}/configure-tun.sh
Restart=on-failure
RestartSec=2
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE
NoNewPrivileges=false
StandardOutput=journal
StandardError=journal
SyslogIdentifier=mr-dns

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable "${SERVICE_NAME}.service" >/dev/null
systemctl restart "${SERVICE_NAME}.service"
sleep 1

# ---------- 11. Status ----------
if systemctl is-active --quiet "${SERVICE_NAME}.service"; then
  log "Service is running."
else
  warn "Service did not start -- check: journalctl -u ${SERVICE_NAME} -n 50 --no-pager"
fi

VPS_IP="$(curl -s -4 --max-time 3 ifconfig.me || hostname -I | awk '{print $1}')"

cat << SUMMARY

================= MR DNS Tunnel — installed =================
Domain (DNS Tunnel Domain) : ${DOMAIN}
VPS Server IP               : ${VPS_IP}
DNS Server Port              : ${PORT}
Secret (Authentication)      : ${SECRET}
  (also saved at ${INSTALL_DIR}/secret.txt, root-only)

--- DNS delegation you must configure at your domain's registrar/DNS provider ---
Create these records for ${DOMAIN} (replace with your actual parent zone as needed):
  NS   ${DOMAIN}.            ->  ns1.${DOMAIN}.
  A    ns1.${DOMAIN}.        ->  ${VPS_IP}
This tells the global DNS system to send all queries for *.${DOMAIN} to this VPS.
Delegation can take from minutes up to a few hours to propagate.

--- Service management ---
Status   : systemctl status ${SERVICE_NAME}
Restart  : systemctl restart ${SERVICE_NAME}
Logs     : journalctl -u ${SERVICE_NAME} -f

--- Quick manual DNS check (once delegation has propagated) ---
  dig @${VPS_IP} -p ${PORT} TXT ping.${DOMAIN}
A reply (even an error reply) proves UDP/53 reaches this box -- use the app's "Test DNS" button
for the same check from the phone, and "Test Tunnel" to also verify the secret/handshake.
===============================================================
SUMMARY
