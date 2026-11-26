#!/usr/bin/env bash
# =============================================================================
#  setup-ca.sh - vytvoření dvouúrovňové PKI pro EST server (VM1)
#
#   Root CA  (ECDSA P-384, 10 let)   - kořen důvěry, podepisuje jen Issuing CA
#     └── Issuing CA (ECDSA P-256, 3 roky) - podepisuje certifikáty zařízení
#           ├── TLS certifikát EST serveru (serverAuth)
#           └── certifikáty IoT bran (clientAuth) - vydává EST server
#
#  Použití:  sudo ./setup-ca.sh --dns est-ca.lab --ip 192.168.56.10
#  Proměnné: CA_DIR (výchozí /var/lib/est-ca)
# =============================================================================
set -euo pipefail

CA_DIR="${CA_DIR:-/var/lib/est-ca}"
EST_DNS="est-ca.lab"
EST_IP="192.168.56.10"
ORG="IoT Lab"
FORCE=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dns)   EST_DNS="$2"; shift 2 ;;
        --ip)    EST_IP="$2";  shift 2 ;;
        --org)   ORG="$2";     shift 2 ;;
        --force) FORCE=1;      shift ;;
        *) echo "Neznámý parametr: $1" >&2; exit 1 ;;
    esac
done

if [[ -f "$CA_DIR/root/root-ca.crt" && $FORCE -ne 1 ]]; then
    echo "CA už existuje v $CA_DIR (pro přegenerování použij --force)." >&2
    exit 1
fi

umask 077
mkdir -p "$CA_DIR"/{root,issuing,tls}

echo "[1/4] Root CA (ECDSA P-384, platnost 10 let)"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 \
    -out "$CA_DIR/root/root-ca.key"
openssl req -x509 -new -sha384 -days 3650 \
    -key "$CA_DIR/root/root-ca.key" \
    -subj "/C=CZ/O=$ORG/CN=IoT Lab Root CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:1" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash" \
    -out "$CA_DIR/root/root-ca.crt"

echo "[2/4] Issuing CA (ECDSA P-256, platnost 3 roky)"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
    -out "$CA_DIR/issuing/issuing-ca.key"
openssl req -new -key "$CA_DIR/issuing/issuing-ca.key" \
    -subj "/C=CZ/O=$ORG/CN=IoT Lab Issuing CA" \
    -out "$CA_DIR/issuing/issuing-ca.csr"
cat > "$CA_DIR/issuing/ext.cnf" <<EOF
basicConstraints       = critical,CA:TRUE,pathlen:0
keyUsage               = critical,keyCertSign,cRLSign
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid:always
EOF
openssl x509 -req -sha384 -days 1095 \
    -in "$CA_DIR/issuing/issuing-ca.csr" \
    -CA "$CA_DIR/root/root-ca.crt" -CAkey "$CA_DIR/root/root-ca.key" \
    -CAcreateserial -extfile "$CA_DIR/issuing/ext.cnf" \
    -out "$CA_DIR/issuing/issuing-ca.crt"

echo "[3/4] TLS certifikát EST serveru (CN=$EST_DNS, IP=$EST_IP)"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
    -out "$CA_DIR/tls/server.key"
openssl req -new -key "$CA_DIR/tls/server.key" \
    -subj "/C=CZ/O=$ORG/CN=$EST_DNS" -out "$CA_DIR/tls/server.csr"
cat > "$CA_DIR/tls/ext.cnf" <<EOF
basicConstraints       = critical,CA:FALSE
keyUsage               = critical,digitalSignature
extendedKeyUsage       = serverAuth
subjectAltName         = DNS:$EST_DNS,IP:$EST_IP
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid:always
EOF
openssl x509 -req -sha256 -days 365 \
    -in "$CA_DIR/tls/server.csr" \
    -CA "$CA_DIR/issuing/issuing-ca.crt" -CAkey "$CA_DIR/issuing/issuing-ca.key" \
    -CAcreateserial -extfile "$CA_DIR/tls/ext.cnf" \
    -out "$CA_DIR/tls/server.crt"
# server posílá klientovi i mezilehlou CA
cat "$CA_DIR/tls/server.crt" "$CA_DIR/issuing/issuing-ca.crt" > "$CA_DIR/tls/server-fullchain.crt"

echo "[4/4] Řetězec důvěry a ověření"
cat "$CA_DIR/issuing/issuing-ca.crt" "$CA_DIR/root/root-ca.crt" > "$CA_DIR/ca-chain.pem"
openssl verify -CAfile "$CA_DIR/root/root-ca.crt" "$CA_DIR/issuing/issuing-ca.crt"
openssl verify -CAfile "$CA_DIR/root/root-ca.crt" -untrusted "$CA_DIR/issuing/issuing-ca.crt" \
    "$CA_DIR/tls/server.crt"

# veřejné certifikáty smí číst kdokoli, klíče jen vlastník
chmod 644 "$CA_DIR"/root/root-ca.crt "$CA_DIR"/issuing/issuing-ca.crt \
          "$CA_DIR"/tls/server*.crt "$CA_DIR"/ca-chain.pem
chmod 755 "$CA_DIR" "$CA_DIR"/root "$CA_DIR"/issuing "$CA_DIR"/tls

FP=$(openssl x509 -in "$CA_DIR/root/root-ca.crt" -noout -fingerprint -sha256 | cut -d= -f2)
echo
echo "================================================================"
echo " PKI vytvořena v $CA_DIR"
echo " Otisk Root CA (SHA-256) - zadej ho do konfigurace brány:"
echo "   $FP"
echo "================================================================"
echo " DOPORUČENÍ: po nasazení přesuň $CA_DIR/root/root-ca.key"
echo " na offline médium - EST server ho ke své činnosti nepotřebuje."
