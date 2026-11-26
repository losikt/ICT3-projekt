#!/usr/bin/env bash
# =============================================================================
#  est-client.sh - EST klient IoT brány (VM2), závislosti: bash, curl, openssl
#
#  Zero-touch provisioning:
#    1) uživatel zadává jednorázový token (předsdílený klíč)
#         est-client bootstrap            (token se zadá interaktivně)
#    2) brána si ověří CA podle otisku z konfigurace, vygeneruje klíč a CSR
#       a přes /simpleenroll získá první certifikát (HTTP Basic: device_id + token)
#    3) systemd timer pak každých 10 minut spouští "est-client run", který přes
#       /simplereenroll (autentizace stávajícím certifikátem - mTLS) získá nový
#       certifikát s novým klíčem. Token už není potřeba.
#
#  Příkazy:  bootstrap [TOKEN] | run | status | whoami | cacerts
# =============================================================================
set -euo pipefail
umask 077

CONF="${EST_CLIENT_CONF:-/etc/est-client/est-client.conf}"
[[ -r "$CONF" ]] || { echo "Chybí konfigurace $CONF" >&2; exit 2; }
# shellcheck source=est-client.conf
source "$CONF"

: "${EST_SERVER:?EST_SERVER není nastaven}"
: "${DEVICE_ID:?DEVICE_ID není nastaven}"
: "${CA_FINGERPRINT:?CA_FINGERPRINT není nastaven}"
STATE_DIR="${STATE_DIR:-/var/lib/est-client}"
KEY_ALG="${KEY_ALG:-ec}"
CURL_TIMEOUT="${CURL_TIMEOUT:-20}"

EST_BASE="$EST_SERVER/.well-known/est"
ROOT="$STATE_DIR/root-ca.pem"        # kotva důvěry (ověřená otiskem)
CHAIN="$STATE_DIR/ca-chain.pem"      # Issuing + Root CA
KEY="$STATE_DIR/device.key"          # privátní klíč brány - nikdy neopouští zařízení
CERT="$STATE_DIR/device.crt"         # aktuální certifikát brány
TOKEN_FILE="$STATE_DIR/bootstrap.token"

mkdir -p "$STATE_DIR"
TMP=$(mktemp -d "$STATE_DIR/.tmp.XXXXXX")
trap 'rm -rf "$TMP"' EXIT

log() { printf '%s [%-5s] %s\n' "$(date '+%F %T')" "$1" "${*:2}"; }
die() { log ERROR "$*"; exit 1; }

# společné volání curl: vrací HTTP kód, tělo odpovědi uloží do souboru $1
est_curl() {
    local out="$1"; shift
    curl -sS --max-time "$CURL_TIMEOUT" --tlsv1.2 -o "$out" -w '%{http_code}' "$@" || true   # při chybě spojení vrací 000
}

norm_fp() { tr -d ': ' <<<"${1#SHA256:}" | tr '[:lower:]' '[:upper:]'; }

# -----------------------------------------------------------------------------
#  1. Distribuce certifikátů CA (RFC 7030, kap. 4.1) + bootstrap důvěry
# -----------------------------------------------------------------------------
fetch_cacerts() {
    local tls_opt code root="" c fp
    if [[ -f "$ROOT" ]]; then
        tls_opt=(--cacert "$ROOT")
    else
        # Brána ještě nezná CA -> TLS nelze ověřit (tzv. bootstrap distribution).
        # Důvěru získáme dodatečně ověřením otisku Root CA z konfigurace.
        log INFO "Kotva důvěry chybí, stahuji /cacerts bez ověření TLS (ověří se otiskem)"
        tls_opt=(--insecure)
    fi
    code=$(est_curl "$TMP/cacerts.b64" "${tls_opt[@]}" "$EST_BASE/cacerts")
    [[ "$code" == 200 ]] || die "/cacerts selhal (HTTP $code)"

    openssl base64 -d -in "$TMP/cacerts.b64" -out "$TMP/cacerts.der"
    openssl pkcs7 -inform DER -in "$TMP/cacerts.der" -print_certs -out "$TMP/cacerts.pem"
    awk -v d="$TMP" '/BEGIN CERT/{n++; f=1} f{print > (d "/ca" n ".pem")} /END CERT/{f=0}' "$TMP/cacerts.pem"

    for c in "$TMP"/ca[0-9]*.pem; do
        fp=$(openssl x509 -in "$c" -noout -fingerprint -sha256 | cut -d= -f2)
        if [[ "$(norm_fp "$fp")" == "$(norm_fp "$CA_FINGERPRINT")" ]] &&
           openssl verify -CAfile "$c" "$c" >/dev/null 2>&1; then     # self-signed = kořen
            root="$c"
        fi
    done
    [[ -n "$root" ]] || die "Otisk Root CA NESOUHLASÍ s konfigurací - možný útok MITM, končím"

    # všechny ostatní certifikáty musí vést ke kořeni
    for c in "$TMP"/ca[0-9]*.pem; do
        openssl verify -CAfile "$root" "$c" >/dev/null || die "Certifikát v /cacerts nenavazuje na Root CA"
    done
    install -m 644 "$root" "$ROOT"
    install -m 644 "$TMP/cacerts.pem" "$CHAIN"
    log OK "Kotva důvěry ověřena: $(openssl x509 -in "$ROOT" -noout -subject | sed 's/subject=//')"
}

# -----------------------------------------------------------------------------
#  Pomocné funkce: klíč, CSR, zpracování odpovědi
# -----------------------------------------------------------------------------
gen_key() {
    case "$KEY_ALG" in
        ec)  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1" 2>/dev/null ;;
        rsa) openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$1" 2>/dev/null ;;
        *)   die "Nepodporovaný KEY_ALG=$KEY_ALG" ;;
    esac
}

# PKCS#10 v DER, zakódovaný base64 = tělo požadavku podle RFC 7030
make_csr() {
    openssl req -new -key "$1" -subj "/CN=$DEVICE_ID" -outform DER -out "$TMP/req.der"
    openssl base64 -in "$TMP/req.der" -out "$2"
}

# odpověď application/pkcs7-mime (certs-only, base64) -> PEM + kontroly
extract_cert() {
    local resp="$1" key="$2" out="$3"
    openssl base64 -d -in "$resp" -out "$TMP/resp.der"
    openssl pkcs7 -inform DER -in "$TMP/resp.der" -print_certs -out "$TMP/resp.pem"
    openssl x509 -in "$TMP/resp.pem" -out "$out"
    # certifikát musí patřit k našemu klíči a vést k ověřené CA
    [[ "$(openssl x509 -in "$out" -noout -pubkey)" == "$(openssl pkey -in "$key" -pubout)" ]] ||
        die "Vydaný certifikát neodpovídá privátnímu klíči"
    openssl verify -CAfile "$ROOT" -untrusted "$CHAIN" "$out" >/dev/null ||
        die "Vydaný certifikát neprošel ověřením řetězu"
}

install_cert() {   # atomická výměna klíče a certifikátu
    [[ -f "$CERT" ]] && cp -p "$CERT" "$CERT.prev" && cp -p "$KEY" "$KEY.prev"
    install -m 600 "$1" "$KEY.new" && mv -f "$KEY.new" "$KEY"
    install -m 644 "$2" "$CERT.new" && mv -f "$CERT.new" "$CERT"
}

cert_info() {
    local end left
    end=$(openssl x509 -in "$CERT" -noout -enddate | cut -d= -f2)
    left=$(( $(date -d "$end" +%s) - $(date +%s) ))
    echo "serial=$(openssl x509 -in "$CERT" -noout -serial | cut -d= -f2 | tr 'A-F' 'a-f' | sed 's/^0*//') platnost_do=\"$end\" zbyva=${left}s"
}

# -----------------------------------------------------------------------------
#  2. Prvotní zařazení - /simpleenroll s jednorázovým tokenem (RFC 7030, kap. 4.2.1)
# -----------------------------------------------------------------------------
enroll() {
    local token code
    [[ -s "$TOKEN_FILE" ]] || die "Chybí bootstrap token ($TOKEN_FILE)"
    token=$(<"$TOKEN_FILE")
    log INFO "Prvotní zařazení (simpleenroll) zařízení $DEVICE_ID"

    gen_key "$TMP/new.key"
    make_csr "$TMP/new.key" "$TMP/req.b64"
    # hlavička Authorization ze souboru -> token není vidět ve výpisu procesů (ps)
    printf 'Authorization: Basic %s\n' "$(printf '%s:%s' "$DEVICE_ID" "$token" | openssl base64 -A)" > "$TMP/auth.hdr"

    code=$(est_curl "$TMP/resp.b64" --cacert "$ROOT" -H @"$TMP/auth.hdr" \
           -H "Content-Type: application/pkcs10" --data-binary @"$TMP/req.b64" \
           "$EST_BASE/simpleenroll")
    case "$code" in
        200) ;;
        401|403)
            # token je neplatný / použitý - smažeme ho, aby timer zbytečně nezvyšoval počet chyb
            mv -f "$TOKEN_FILE" "$TOKEN_FILE.rejected"
            die "Server odmítl token (HTTP $code): $(head -c 200 "$TMP/resp.b64")" ;;
        *)  die "simpleenroll selhal (HTTP $code): $(head -c 200 "$TMP/resp.b64" 2>/dev/null)" ;;
    esac

    extract_cert "$TMP/resp.b64" "$TMP/new.key" "$TMP/new.crt"
    install_cert "$TMP/new.key" "$TMP/new.crt"
    shred -u "$TOKEN_FILE" 2>/dev/null || rm -f "$TOKEN_FILE"      # token je spotřebován
    log OK "Certifikát získán: $(cert_info)"
}

# -----------------------------------------------------------------------------
#  3. Obnova - /simplereenroll s autentizací stávajícím certifikátem (kap. 4.2.2)
# -----------------------------------------------------------------------------
reenroll() {
    local code
    log INFO "Obnova certifikátu (simplereenroll), stávající: $(cert_info)"
    gen_key "$TMP/new.key"                       # rotace klíče při každé obnově
    make_csr "$TMP/new.key" "$TMP/req.b64"

    code=$(est_curl "$TMP/resp.b64" --cacert "$ROOT" --cert "$CERT" --key "$KEY" \
           -H "Content-Type: application/pkcs10" --data-binary @"$TMP/req.b64" \
           "$EST_BASE/simplereenroll")
    [[ "$code" == 200 ]] || die "simplereenroll selhal (HTTP $code): $(head -c 200 "$TMP/resp.b64" 2>/dev/null)"

    extract_cert "$TMP/resp.b64" "$TMP/new.key" "$TMP/new.crt"
    install_cert "$TMP/new.key" "$TMP/new.crt"
    log OK "Certifikát obnoven:  $(cert_info)"
}

# ukázka použití certifikátu - přihlášení k chráněné službě pomocí mTLS
whoami() {
    local code
    code=$(est_curl "$TMP/whoami.json" --cacert "$ROOT" --cert "$CERT" --key "$KEY" \
           "$EST_SERVER/api/v1/whoami")
    if [[ "$code" == 200 ]]; then
        log OK "Přihlášení certifikátem: $(tr -d '\n' < "$TMP/whoami.json" | tr -s ' ')"
    else
        log WARN "Přihlášení certifikátem selhalo (HTTP $code): $(head -c 200 "$TMP/whoami.json" 2>/dev/null)"
        return 1
    fi
}

# -----------------------------------------------------------------------------
cmd_run() {            # volá systemd timer každých 10 minut
    exec 9>"$STATE_DIR/.lock"
    flock -n 9 || { log WARN "Jiná instance už běží"; exit 0; }

    [[ -f "$ROOT" ]] || fetch_cacerts
    if [[ ! -f "$CERT" ]]; then
        enroll
    elif ! openssl x509 -in "$CERT" -noout -checkend 0 >/dev/null; then
        if [[ -s "$TOKEN_FILE" ]]; then
            log WARN "Certifikát vypršel, používám nový bootstrap token"
            enroll
        else
            die "Certifikát vypršel - obnova přes mTLS není možná. Vytvoř na CA nový token a spusť: est-client bootstrap"
        fi
    else
        reenroll
    fi
    whoami || true
}

cmd_bootstrap() {
    local token="${1:-}"
    if [[ -z "$token" ]]; then
        read -rsp "Zadej jednorázový token pro $DEVICE_ID: " token; echo
    fi
    [[ -n "$token" ]] || die "Token je prázdný"
    printf '%s' "$token" > "$TOKEN_FILE"; chmod 600 "$TOKEN_FILE"
    # nové zařazení = nová důvěra i nová identita
    rm -f "$ROOT" "$CHAIN"
    [[ -f "$CERT" ]] && mv -f "$CERT" "$CERT.old" && mv -f "$KEY" "$KEY.old"
    fetch_cacerts
    enroll
    whoami || true
}

cmd_status() {
    [[ -f "$CERT" ]] || { echo "Brána nemá certifikát (spusť: est-client bootstrap)"; exit 1; }
    openssl x509 -in "$CERT" -noout -subject -issuer -serial -startdate -enddate
    openssl x509 -in "$CERT" -noout -ext subjectAltName,extendedKeyUsage 2>/dev/null | sed 's/^/  /'
    echo "Klíč: $(openssl pkey -in "$KEY" -noout -text 2>/dev/null | head -1)"
    echo "Stav: $(cert_info)"
    openssl verify -CAfile "$ROOT" -untrusted "$CHAIN" "$CERT"
}

case "${1:-}" in
    bootstrap) cmd_bootstrap "${2:-}" ;;
    run)       cmd_run ;;
    status)    cmd_status ;;
    whoami)    whoami ;;
    cacerts)   fetch_cacerts ;;
    *) echo "Použití: $0 {bootstrap [TOKEN]|run|status|whoami|cacerts}" >&2; exit 2 ;;
esac
