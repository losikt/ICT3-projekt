#!/usr/bin/env bash
# =============================================================================
#  install.sh - instalace EST serveru a certifikační autority na VM1
#  Použití:  sudo ./install.sh [DNS_NAZEV] [IP_ADRESA] [SIT_BRAN]
#            sudo ./install.sh est-ca.lab 192.168.56.10 192.168.56.0/24
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")"
[[ $EUID -eq 0 ]] || { echo "Spusť přes sudo." >&2; exit 1; }

DNS="${1:-est-ca.lab}"
IP="${2:-192.168.56.10}"
NET="${3:-192.168.56.0/24}"

echo "==> Balíčky"
apt-get update -qq
apt-get install -y -qq python3 python3-cryptography openssl sqlite3 curl >/dev/null

echo "==> Systémový uživatel 'est' (služba neběží jako root)"
id est &>/dev/null || useradd --system --home-dir /var/lib/est-ca --no-create-home \
                              --shell /usr/sbin/nologin est

echo "==> PKI"
if [[ -f /var/lib/est-ca/root/root-ca.crt ]]; then
    echo "    CA už existuje, přeskakuji (/var/lib/est-ca)"
else
    CA_DIR=/var/lib/est-ca ./setup-ca.sh --dns "$DNS" --ip "$IP"
fi
chown -R est:est /var/lib/est-ca
chown -R root:root /var/lib/est-ca/root          # klíč Root CA službě nepatří
chmod 600 /var/lib/est-ca/root/root-ca.key

echo "==> Soubory služby"
install -d -m 755 /opt/est-server /etc/est-server
install -m 755 est_server.py est_admin.py /opt/est-server/
[[ -f /etc/est-server/est-server.conf ]] || install -m 644 est-server.conf /etc/est-server/
install -m 755 est-admin /usr/local/bin/est-admin
install -m 644 est-server.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now est-server
systemctl restart est-server

if command -v ufw &>/dev/null && ufw status | grep -q "Status: active"; then
    echo "==> Firewall: povoluji 8443/tcp ze sítě $NET"
    ufw allow from "$NET" to any port 8443 proto tcp
fi

sleep 2
echo "==> Test služby"
curl -s --resolve "$DNS:8443:127.0.0.1" --cacert /var/lib/est-ca/root/root-ca.crt \
     "https://$DNS:8443/api/v1/health"
echo
est-admin fingerprint
echo
echo "Hotovo. Token pro bránu vytvoříš příkazem:  sudo est-admin token create iot-gw01"
