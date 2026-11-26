# ICT3-projekt
------------------------------------------------------------------

Bezpečnost IoT bran, správa certifikátů přes EST/SCEP

------------------------------------------------------------------

V repozitáři jsou dostupné scripty pro oba virtuální stroje.

**Viruální stroje jsou ke stažení na : <url>[sharepoint](https://vutbr-my.sharepoint.com/:u:/r/personal/247574_vutbr_cz/_layouts/15/onedrive.aspx?id=%2Fpersonal%2F247574%5Fvutbr%5Fcz%2FDocuments%2FVMs%2Ezip&parent=%2Fpersonal%2F247574%5Fvutbr%5Fcz%2FDocuments&share=cQruVljLGcZWSaOpk3pMnU34EgUDoj6Dnsfc8qYy8vO4srQhZg)</url>**

------------------------------------------------------------------

Pístupové údaje k VM

| ----- 				|    VM1    |    VM2    |

| login 			 |   vm_ca   |   vm_cl   |

| password  |   vmca    |   vmcl    |


IP adresy v Host only síti:

|   VM1   |    192.168.56.10    |

|   VM2   |    192.168.56.20    |

NAT z DHCP

------------------------------------------------------------------

Při prvním spuštění by měl být synchronizovaný čas, pro ověření `timedatectl`. Řádek **System clock synchronized** by měl být **Yes**

V případě, že čas není synchronizovaný:

```bash
sudo timedatectl set-timezone Europe/Prague
sudo timedatectl set-ntp true
```

**!** Synchronizace může chvilku trvat

Server toleruje 5 minut odchylku v časech

------------------------------------------------------------------

Skripty pro konfiguraci jsou nahrané na VMs, a protože je potřeba kopírovat klíče doporučujeme připojit se přes ssh

```bash
ssh vm_ca@192.168.56.10
ssh vm_cl@192.168.56.20
```

v případě problému s ssh klíčem odstrante existující otisky pro ip adresy VM
```bash
ssh-keygen -R 192.168.56.10
ssh-keygen -R 192.168.56.20
```
a nový otisk potvrdte `yes`

-----------------------------------------------------------------

## VM1 : Certifikační autorita a EST server

### Instalace

```bash
cd ~/vm1-est-ca
chmod +x *.sh est-admin est_*.py
sudo ./install.sh est-ca.lab 192.168.56.10 192.168.56.0/24
```

Skript provede tyto kroky:
 
1. nainstaluje `python3-cryptography`, `openssl`, `sqlite3` a `curl`,
2. vytvoří systémového uživatele `est`, pod kterým služba běží,
3. vytvoří Root CA (ECDSA P-384, 10 let), Issuing CA (P-256, 3 roky) a TLS certifikát serveru pro `est-ca.lab` a 192.168.56.10,
4. nastaví práva, aby se ke klíči Root CA dostal jen root,
5. nainstaluje a spustí službu `est-server` (port 8443),
6. pokud je zapnutý firewall `ufw`, povolí port 8443 jen ze sítě 192.168.56.0/24,
7. otestuje server a vypíše **otisk Root CA**.

### Ověření instalace

```bash
systemctl status est-server --no-pager
sudo ss -tlnp | grep 8443
```

V novém ssh terminálu na VM1 si můžete otevřít log serveru

```bash
journalctl -u est server -f
```

### Token a otisk pro bránu

```bash
    sudo est-admin fingerprint
```
Oba údaje si zkopírute z terminálu, jsou potřeba na VM2.
 
- Token je jednorázový, platí 24 hodin a znovu zobrazit nejde, protože se ukládá jen jeho hash. Při ztrátě, vytvoření nového zneplatní existující.
- **ID zařízení** smí obsahovat jen malá písmena, číslice, tečku a pomlčku. Podtržítko není povolené, například `vm_cl` server odmítne.

## VM2: brána a zero-touch provisioning
 
### Instalace klienta

```bash
cd ~/vm2-gateway
chmod +x *.sh
sudo ./install.sh 192.168.56.10 "<fingerprint od serveru>" iot-gw01 est-ca.lab
```

Skript nainstaluje `curl` a `openssl` a přidá `est-ca.lab` do `/etc/hosts`. Klienta nakopíruje do `/usr/local/sbin/est-client` a vytvoří konfiguraci `/etc/est-client/est-client.conf`. Nainstaluje i časovač systemd, zatím ho ale nezapne. Na konci ověří, že je server dostupný.

### Ověření instalace

```bash
grep -v '^#' /etc/est-client/est-client.conf | grep .
```

### Bootstrap

```bash
sudo est-client bootstrap
```
V tomto kroku použijte token z VM1. Při psaní není vidět, podobně jako heslo. Správný výstup má pět řádků:
```
[INFO ] Kotva důvěry chybí, stahuji /cacerts bez ověření TLS (ověří se otiskem)
[OK   ] Kotva důvěry ověřena: C = CZ, O = IoT Lab, CN = IoT Lab Root CA
[INFO ] Prvotní zařazení (simpleenroll) zařízení iot-gw01
[OK   ] Certifikát získán: serial=... platnost_do="..." zbyva=3600s
[OK   ] Přihlášení certifikátem: { "device_id": "iot-gw01", ... }
```

### Automatická obnova každých 10 minut
 
```bash
sudo systemctl enable --now est-client.timer
systemctl list-timers est-client.timer --no-pager
```
 
Časovač spustí první obnovu hned a pak vždy 10 minut po předchozí. Funguje i po restartu VM. Když se VM2 vypne na déle než 60 minut, certifikát vyprší a brána potřebuje nový token.

Na VM1:
```bash
    sudo est-admin fingerprint
```
Na VM2 
```bash
sudo est-client bootstrap
```

## Ověření obnovy

Obovy proběhnou při spuštění timeru a poté každých 10 minut

Na VM1 :
```bash
sudo est-admin certs --device iot-gw01
sudo est-admin events -n 20
```

Na VM2 :
```bash
journalctl -u est-client --since "-35min" --no-pager | grep -E "OK|ERROR"
sudo est-client status
```

## Bezpečnostní testy

Na VMs na sdíleném úložišti není testový script je nutné si ho tam přesunout :)

### Automatická sada (spouští se z VM2, admin kroky jdou přes SSH na VM1)

Testy používají vlastní identitu `iot-gw-test` a dočasný adresář. **Běžící bránu `iot-gw01` nenaruší.**

Jednorázová příprava:
```bash
# VM1: uživatel student smí bez hesla spouštět jen est-admin
echo 'student ALL=(root) NOPASSWD: /usr/local/bin/est-admin' | sudo tee /etc/sudoers.d/est-admin
# VM2: SSH klíč roota na VM1
sudo ssh-keygen -t ed25519 -N '' -f /root/.ssh/id_ed25519
sudo ssh-copy-id student@192.168.56.10
```
Spuštění:
```bash
cd ~/est-iot/testy && chmod +x run-tests.sh
sudo ADMIN="ssh student@192.168.56.10 sudo est-admin" ./run-tests.sh | tee vysledek-testu.txt
```

| # | Scénář | Očekávaný výsledek |
|---|--------|--------------------|
| T1 | bootstrap důvěry + enroll tokenem | certifikát získán |
| T2 | opakované použití tokenu (replay) | 401 `no active token` |
| T3 | 5 chybných tokenů (brute force) | 401, pak i správný token `locked` |
| T4 | enroll bez autentizace | 401 `authentication required` |
| T5 | token pro gw02, CSR s CN=gw01 (podvržení identity) | 400 `CN does not match` |
| T6 | CSR s poškozeným podpisem (proof-of-possession) | 400 `signature invalid` |
| T7 | reenroll bez klientského certifikátu | 401 `client certificate required` |
| T8 | reenroll certifikátem z cizí CA | TLS handshake odmítnut |
| T9 | 3 cykly obnovy | pokaždé nové sériové číslo i nový klíč |
| T10 | přihlášení nahrazeným (starým) certifikátem | 403 `superseded` |
| T11 | podvržená CA (špatný otisk) – MITM při bootstrapu | klient odmítne pokračovat |
| T12 | revokace zařízení správcem | 403 u obnovy i přihlášení |
| T13 | vypršelý certifikát (volitelný) | klient žádá nový token, server odmítne TLS |

**T13 – test expirace (volitelný, trvá ~1 min).** Na VM1 spusť druhou instanci serveru s platností 1 minuta:
```bash
sudo sed -e 's/^port .*/port = 8444/' -e 's/^cert_validity_minutes.*/cert_validity_minutes = 1/' \
         -e 's/^clock_skew_minutes.*/clock_skew_minutes = 0/' /etc/est-server/est-server.conf \
  | sudo tee /etc/est-server/est-server-expiry.conf >/dev/null
sudo ufw allow from 192.168.56.0/24 to any port 8444 proto tcp     # jen pokud je ufw aktivní
sudo -u est python3 /opt/est-server/est_server.py -c /etc/est-server/est-server-expiry.conf
```
Na VM2 pak přidej proměnnou `EXPIRY_URL`:
```bash
sudo ADMIN="ssh student@192.168.56.10 sudo est-admin" EXPIRY_URL=https://est-ca.lab:8444 ./run-tests.sh
```
