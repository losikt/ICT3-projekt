#!/usr/bin/env bash
# =============================================================================
#  install.sh - instalace EST klienta na IoT bránu (VM2)
#  Použití:  sudo ./install.sh <IP_EST_SERVERU> <OTISK_ROOT_CA> [DEVICE_ID] [DNS_NAZEV]
#     např.  sudo ./install.sh 192.168.56.10 59:38:34:CE:...:62:AD iot-gw01 est-ca.lab
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")"
[[ $EUID -eq 0 ]] || { echo "Spusť přes sudo." >&2; exit 1; }
[[ $# -ge 2 ]] || { sed -n '3,5p' "$0"; exit 1; }

SERVER_IP="$1"
FINGERPRINT="$2"
DEVICE_ID="${3:-iot-gw01}"
DNS="${4:-est-ca.lab}"

echo "==> Balíčky"
apt-get update -qq
apt-get install -y -qq curl openssl >/dev/null

echo "==> Překlad jména $DNS -> $SERVER_IP"
grep -q "[[:space:]]$DNS\$" /etc/hosts || echo "$SERVER_IP $DNS" >> /etc/hosts

echo "==> Soubory klienta"
install -m 755 est-client.sh /usr/local/sbin/est-client
install -d -m 755 /etc/est-client
install -d -m 700 /var/lib/est-client
if [[ ! -f /etc/est-client/est-client.conf ]]; then
    sed -e "s|^EST_SERVER=.*|EST_SERVER=\"https://$DNS:8443\"|" \
        -e "s|^DEVICE_ID=.*|DEVICE_ID=\"$DEVICE_ID\"|" \
        -e "s|^CA_FINGERPRINT=.*|CA_FINGERPRINT=\"$FINGERPRINT\"|" \
        est-client.conf > /etc/est-client/est-client.conf
    chmod 644 /etc/est-client/est-client.conf
fi
install -m 644 est-client.service est-client.timer /etc/systemd/system/
systemctl daemon-reload

echo "==> Test dostupnosti EST serveru"
curl -sk --max-time 5 "https://$DNS:8443/api/v1/health" || echo "!! Server nedostupný - zkontroluj síť a firewall"
echo
echo "Další krok:"
echo "   sudo est-client bootstrap                       # zadej jednorázový token z CA"
echo "   sudo systemctl enable --now est-client.timer    # automatická obnova každých 10 min"
