#!/usr/bin/env bash
# =============================================================================
#  run-tests.sh - automatizované testy EST serveru a klienta
#
#  Pozitivní i negativní scénáře (bezpečnostní testy). Spouští se na bráně (VM2);
#  administrátorské kroky (vytvoření tokenu, revokace) volá na VM1 přes SSH.
#  Testy používají vlastní testovací identitu a dočasný adresář, takže
#  NENARUŠÍ běžící bránu iot-gw01.
#
#  Použití (VM2):
#     sudo ADMIN="ssh student@192.168.56.10 sudo est-admin" ./run-tests.sh
#
#  Proměnné:  ADMIN        příkaz pro est-admin (výchozí: lokální est-admin)
#             CLIENT_CONF  konfigurace klienta (výchozí /etc/est-client/est-client.conf)
#             TEST_DEVICE  testovací identita (výchozí iot-gw-test)
#             EXPIRY_URL   (volitelné) instance serveru s platností certifikátu 1 min
# =============================================================================
set -uo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd)
CLIENT_CONF="${CLIENT_CONF:-/etc/est-client/est-client.conf}"
ADMIN="${ADMIN:-est-admin}"
CLIENT="$HERE/vm2-gateway/est-client.sh"
[[ -x "$CLIENT" ]] || CLIENT=/usr/local/sbin/est-client
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT

# testovací kopie konfigurace: jiná identita, dočasný stavový adresář
sed -e "s#^DEVICE_ID=.*#DEVICE_ID=\"${TEST_DEVICE:-iot-gw-test}\"#" \
    -e "s#^STATE_DIR=.*#STATE_DIR=\"$W/state\"#" "$CLIENT_CONF" > "$W/client.conf"
CLIENT_CONF="$W/client.conf"
export EST_CLIENT_CONF="$CLIENT_CONF"
# shellcheck disable=SC1090
source "$CLIENT_CONF"
EST="$EST_SERVER/.well-known/est"
S="$STATE_DIR"
$ADMIN unblock "$DEVICE_ID" >/dev/null 2>&1 || true     # po předchozím běhu testů

PASS=0; FAIL=0
hdr()  { printf '\n\033[1m=== %s\033[0m\n' "$*"; }
ok()   { printf '  \033[32mPASS\033[0m %s\n' "$*"; PASS=$((PASS+1)); }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$*"; FAIL=$((FAIL+1)); }
expect() {  # expect <očekávaný kód> <skutečný kód> <popis>
    if [[ "$2" == "$1" ]]; then ok "$3 (HTTP $2)"; else bad "$3 (čekáno $1, dostal $2)"; fi
}
new_token() { $ADMIN token create "$1" | sed -n 's/^Token *: //p'; }
csr_b64() {   # csr_b64 <CN> <výstup> [klíč]
    local key="${3:-$W/k.pem}"
    [[ -f "$key" ]] || openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$key" 2>/dev/null
    openssl req -new -key "$key" -subj "/CN=$1" -outform DER | openssl base64 > "$2"
}
post() {      # post <endpoint> <tělo> [curl volby...] -> HTTP kód
    local ep="$1" body="$2"; shift 2
    curl -s -o "$W/resp" -w '%{http_code}' --cacert "$S/root-ca.pem" \
         -H 'Content-Type: application/pkcs10' --data-binary @"$body" "$@" "$EST/$ep" || true
}

hdr "T1  Bootstrap důvěry + prvotní zařazení jednorázovým tokenem"
TOKEN=$(new_token "$DEVICE_ID")
echo "  token: $TOKEN"
if $CLIENT bootstrap "$TOKEN" > "$W/t1.log" 2>&1; then
    sed 's/^/  | /' "$W/t1.log"; ok "brána získala první certifikát"
else
    sed 's/^/  | /' "$W/t1.log"; bad "bootstrap selhal"
fi

hdr "T2  Opakované použití stejného tokenu (replay)"
csr_b64 "$DEVICE_ID" "$W/csr"
code=$(post simpleenroll "$W/csr" -u "$DEVICE_ID:$TOKEN")
expect 401 "$code" "token už byl spotřebován -> $(cat "$W/resp")"

hdr "T3  Chybný token + zablokování po 5 pokusech (brute force)"
T3DEV="iot-gw-bruteforce"
GOOD=$(new_token "$T3DEV")
for i in 1 2 3 4 5; do
    code=$(post simpleenroll "$W/csr" -u "$T3DEV:AAAA-BBBB-CCCC-DDD$i")
    echo "  pokus $i: HTTP $code $(cat "$W/resp")"
done
csr_b64 "$T3DEV" "$W/csr3"
code=$(post simpleenroll "$W/csr3" -u "$T3DEV:$GOOD")
expect 401 "$code" "i správný token je po 5 chybách zablokován -> $(cat "$W/resp")"

hdr "T4  Požadavek bez autentizace"
code=$(post simpleenroll "$W/csr")
expect 401 "$code" "simpleenroll bez hesla -> $(cat "$W/resp")"

hdr "T5  CSR s cizí identitou (token pro gw02, CN=gw01)"
T5TOK=$(new_token iot-gw02)
csr_b64 "$DEVICE_ID" "$W/csr5"
code=$(post simpleenroll "$W/csr5" -u "iot-gw02:$T5TOK")
expect 400 "$code" "podvržení identity -> $(cat "$W/resp")"

hdr "T6  Poškozený podpis CSR (chybí proof-of-possession)"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$W/k6.pem" 2>/dev/null
openssl req -new -key "$W/k6.pem" -subj "/CN=iot-gw02" -outform DER -out "$W/csr6.der"
python3 - "$W/csr6.der" <<'EOF'
import sys; p=sys.argv[1]; d=bytearray(open(p,'rb').read()); d[-5]^=0xFF; open(p,'wb').write(d)
EOF
openssl base64 -in "$W/csr6.der" > "$W/csr6"
code=$(post simpleenroll "$W/csr6" -u "iot-gw02:$T5TOK")
expect 400 "$code" "neplatný podpis CSR -> $(cat "$W/resp")"

hdr "T7  Obnova bez klientského certifikátu"
code=$(post simplereenroll "$W/csr")
expect 401 "$code" "simplereenroll bez mTLS -> $(cat "$W/resp")"

hdr "T8  Obnova certifikátem z cizí (útočníkovy) CA"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
    -subj "/CN=Evil CA" -keyout "$W/evil-ca.key" -out "$W/evil-ca.crt" 2>/dev/null
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$DEVICE_ID" \
    -keyout "$W/evil.key" -out "$W/evil.csr" 2>/dev/null
openssl x509 -req -in "$W/evil.csr" -CA "$W/evil-ca.crt" -CAkey "$W/evil-ca.key" \
    -CAcreateserial -days 1 -out "$W/evil.crt" 2>/dev/null
code=$(post simplereenroll "$W/csr" --cert "$W/evil.crt" --key "$W/evil.key")
expect 000 "$code" "server odmítl TLS handshake s cizím certifikátem"

hdr "T9  Pravidelná obnova (3 cykly) - rotace klíče i sériového čísla"
for i in 1 2 3; do
    before=$(openssl x509 -in "$S/device.crt" -noout -serial)
    kbefore=$(openssl pkey -in "$S/device.key" -pubout | sha256sum | cut -c1-16)
    $CLIENT run 2>&1 | sed 's/^/  | /'
    after=$(openssl x509 -in "$S/device.crt" -noout -serial)
    kafter=$(openssl pkey -in "$S/device.key" -pubout | sha256sum | cut -c1-16)
    if [[ "$before" != "$after" && "$kbefore" != "$kafter" ]]; then
        ok "cyklus $i: nové sériové číslo i nový klíč ($kbefore -> $kafter)"
    else
        bad "cyklus $i: certifikát se nezměnil"
    fi
    sleep 2
done

hdr "T10 Nahrazený (superseded) certifikát"
code=$(curl -s -o "$W/resp" -w '%{http_code}' --cacert "$S/root-ca.pem" \
       --cert "$S/device.crt.prev" --key "$S/device.key.prev" "$EST_SERVER/api/v1/whoami")
expect 403 "$code" "starý certifikát už nelze použít k přihlášení -> $(head -c 80 "$W/resp")"

hdr "T11 Podvržená CA při bootstrapu (špatný otisk v konfiguraci - MITM)"
sed "s/^CA_FINGERPRINT=.*/CA_FINGERPRINT=\"$(openssl x509 -in "$W/evil-ca.crt" -noout -fingerprint -sha256 | cut -d= -f2)\"/; s#^STATE_DIR=.*#STATE_DIR=\"$W/mitm\"#" \
    "$CLIENT_CONF" > "$W/mitm.conf"
if EST_CLIENT_CONF="$W/mitm.conf" $CLIENT bootstrap "XXXX-XXXX-XXXX-XXXX" > "$W/t11.log" 2>&1; then
    bad "klient přijal CA s jiným otiskem"
else
    sed 's/^/  | /' "$W/t11.log"; ok "klient odmítl CA, jejíž otisk nesouhlasí"
fi

hdr "T12 Zablokování (revokace) zařízení administrátorem"
$ADMIN revoke "$DEVICE_ID" | sed 's/^/  | /'
code=$(post simplereenroll "$W/csr" --cert "$S/device.crt" --key "$S/device.key")
expect 403 "$code" "obnova zablokovaného zařízení -> $(cat "$W/resp")"
code=$(curl -s -o "$W/resp" -w '%{http_code}' --cacert "$S/root-ca.pem" \
       --cert "$S/device.crt" --key "$S/device.key" "$EST_SERVER/api/v1/whoami")
expect 403 "$code" "přihlášení revokovaným certifikátem"
$ADMIN unblock "$DEVICE_ID" | sed 's/^/  | /'

if [[ -n "${EXPIRY_URL:-}" ]]; then
    hdr "T13 Vypršelý certifikát (druhá instance serveru, platnost 1 min)"
    TOKEN=$(new_token "$DEVICE_ID")
    sed "s#^EST_SERVER=.*#EST_SERVER=\"$EXPIRY_URL\"#; s#^STATE_DIR=.*#STATE_DIR=\"$W/exp\"#" \
        "$CLIENT_CONF" > "$W/exp.conf"
    if ! EST_CLIENT_CONF="$W/exp.conf" $CLIENT bootstrap "$TOKEN" > "$W/t13a.log" 2>&1; then
        sed 's/^/  | /' "$W/t13a.log"; bad "bootstrap proti $EXPIRY_URL selhal - test přeskočen"
    else
        sed 's/^/  | /' "$W/t13a.log"
        echo "  čekám 65 s na vypršení certifikátu..."
        sleep 65
        if EST_CLIENT_CONF="$W/exp.conf" $CLIENT run > "$W/t13.log" 2>&1; then
            bad "klient obnovil vypršelý certifikát"
        elif grep -q "vypršel" "$W/t13.log"; then
            sed 's/^/  | /' "$W/t13.log"; ok "klient správně vyžaduje nové zařazení tokenem"
        else
            sed 's/^/  | /' "$W/t13.log"; bad "klient selhal z jiného důvodu"
        fi
        code=$(post simplereenroll "$W/csr" --cert "$W/exp/device.crt" --key "$W/exp/device.key")
        expect 000 "$code" "server odmítl TLS handshake s vypršelým certifikátem"
    fi
fi

hdr "Auditní log serveru (posledních 25 událostí)"
$ADMIN events -n 25

printf '\n\033[1mVÝSLEDEK: %d PASS, %d FAIL\033[0m\n' "$PASS" "$FAIL"
[[ $FAIL -eq 0 ]]
