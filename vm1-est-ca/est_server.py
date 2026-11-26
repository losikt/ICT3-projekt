#!/usr/bin/env python3
"""
est_server.py - minimalistický EST server (RFC 7030) pro IoT laboratoř.

Implementované operace (REST rozhraní nad HTTPS):
  GET  /.well-known/est/cacerts         - distribuce certifikátů CA (bez autentizace)
  GET  /.well-known/est/csrattrs        - požadované atributy CSR (zde žádné -> 204)
  POST /.well-known/est/simpleenroll    - první vydání certifikátu,
                                          autentizace HTTP Basic: device_id + jednorázový token
  POST /.well-known/est/simplereenroll  - obnova certifikátu, autentizace klientským
                                          certifikátem (mTLS)
  GET  /api/v1/health                   - stav služby (JSON)
  GET  /api/v1/whoami                   - ukázková chráněná služba: přihlášení certifikátem

Závislosti: Python 3.10+, python3-cryptography (apt), nic dalšího.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import configparser
import contextlib
import datetime as dt
import hashlib
import hmac
import json
import logging
import re
import secrets
import sqlite3
import ssl
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

LOG = logging.getLogger("est-server")
UTC = dt.timezone.utc
DEVICE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{0,62}$")
TOKEN_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"   # bez 0/O, 1/I - kvůli ručnímu opisu
MAX_BODY = 16 * 1024

DEFAULT_CONFIG = {
    "server": {
        "listen": "0.0.0.0",
        "port": "8443",
        "tls_cert": "/var/lib/est-ca/tls/server-fullchain.crt",
        "tls_key": "/var/lib/est-ca/tls/server.key",
    },
    "ca": {
        "issuing_cert": "/var/lib/est-ca/issuing/issuing-ca.crt",
        "issuing_key": "/var/lib/est-ca/issuing/issuing-ca.key",
        "root_cert": "/var/lib/est-ca/root/root-ca.crt",
        "organization": "IoT Lab",
    },
    "policy": {
        "cert_validity_minutes": "60",
        "clock_skew_minutes": "5",
        "token_ttl_hours": "24",
        "token_max_failures": "5",
    },
    "db": {"path": "/var/lib/est-ca/est.db"},
}


DEFAULT_CONFIG_PATH = "/etc/est-server/est-server.conf"


def load_config(path: str) -> configparser.ConfigParser:
    """Načte konfiguraci; chybějící soubor je chyba (žádný tichý návrat k výchozím hodnotám)."""
    cfg = configparser.ConfigParser()
    cfg.read_dict(DEFAULT_CONFIG)
    try:
        with open(path, encoding="utf-8") as f:
            cfg.read_file(f)
    except OSError as e:
        raise SystemExit(f"Konfigurační soubor nelze načíst: {path} ({e.strerror})")
    return cfg


def now_ts() -> int:
    return int(time.time())


def not_after(cert: x509.Certificate) -> dt.datetime:
    """Kompatibilní s cryptography 41 (Ubuntu 24.04) i novějšími verzemi."""
    v = getattr(cert, "not_valid_after_utc", None)
    return v if v is not None else cert.not_valid_after.replace(tzinfo=UTC)


def not_before(cert: x509.Certificate) -> dt.datetime:
    v = getattr(cert, "not_valid_before_utc", None)
    return v if v is not None else cert.not_valid_before.replace(tzinfo=UTC)


def cert_cn(cert_or_csr) -> str | None:
    attrs = cert_or_csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return attrs[0].value if attrs else None


def serial_hex(cert: x509.Certificate) -> str:
    return format(cert.serial_number, "x")


# =============================================================================
#  Databáze: jednorázové tokeny, vydané certifikáty, zařízení, audit
# =============================================================================
SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    device_id   TEXT PRIMARY KEY,
    status      TEXT NOT NULL DEFAULT 'active',      -- active | blocked
    created_at  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS tokens (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id        TEXT NOT NULL REFERENCES devices(device_id),
    token_hash       TEXT NOT NULL,                  -- SHA-256, token se neukládá v čitelné podobě
    created_at       INTEGER NOT NULL,
    expires_at       INTEGER NOT NULL,
    used_at          INTEGER,
    failed_attempts  INTEGER NOT NULL DEFAULT 0,
    revoked          INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS certs (
    serial       TEXT PRIMARY KEY,
    device_id    TEXT NOT NULL,
    not_before   INTEGER NOT NULL,
    not_after    INTEGER NOT NULL,
    issued_at    INTEGER NOT NULL,
    method       TEXT NOT NULL,                      -- enroll | reenroll
    status       TEXT NOT NULL DEFAULT 'valid',      -- valid | superseded | revoked
    replaced_by  TEXT
);
CREATE TABLE IF NOT EXISTS events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         INTEGER NOT NULL,
    client_ip  TEXT,
    device_id  TEXT,
    operation  TEXT NOT NULL,
    result     TEXT NOT NULL,                        -- OK | DENIED | ERROR
    detail     TEXT
);
"""


def normalize_token(token: str) -> str:
    return token.strip().upper().replace("-", "").replace(" ", "")


def hash_token(token: str) -> str:
    return hashlib.sha256(normalize_token(token).encode()).hexdigest()


class Database:
    def __init__(self, path: str):
        self.path = path

    def connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA journal_mode=WAL")
        return con

    @contextlib.contextmanager
    def session(self):
        """Krátké spojení pro jeden dotaz / transakci (autocommit), vždy se zavře."""
        con = self.connect()
        try:
            yield con
        finally:
            con.close()

    def init(self) -> None:
        with self.session() as con:
            con.executescript(SCHEMA)

    # ---- zařízení a tokeny ---------------------------------------------------
    def create_token(self, device_id: str, ttl_hours: float) -> str:
        raw = "".join(secrets.choice(TOKEN_ALPHABET) for _ in range(16))   # 80 bitů entropie
        token = "-".join(raw[i:i + 4] for i in range(0, 16, 4))
        now = now_ts()
        with self.session() as con:
            con.execute("BEGIN IMMEDIATE")
            con.execute("INSERT OR IGNORE INTO devices(device_id, status, created_at) "
                        "VALUES (?, 'active', ?)", (device_id, now))
            # starší nepoužité tokeny stejného zařízení zneplatníme
            con.execute("UPDATE tokens SET revoked=1 WHERE device_id=? AND used_at IS NULL", (device_id,))
            con.execute("INSERT INTO tokens(device_id, token_hash, created_at, expires_at) "
                        "VALUES (?,?,?,?)", (device_id, hash_token(token), now, now + int(ttl_hours * 3600)))
            con.execute("COMMIT")
        return token

    def check_token(self, device_id: str, token: str, max_failures: int) -> tuple[int | None, str]:
        """Ověří token bez spotřebování. Vrací (token_id, důvod)."""
        now = now_ts()
        with self.session() as con:
            rows = con.execute(
                "SELECT * FROM tokens WHERE device_id=? AND used_at IS NULL AND revoked=0",
                (device_id,)).fetchall()
            if not rows:
                return None, "no active token for device"
            want = hash_token(token)
            for r in rows:
                if r["expires_at"] < now:
                    continue
                if r["failed_attempts"] >= max_failures:
                    continue
                if hmac.compare_digest(r["token_hash"], want):
                    return r["id"], "ok"
            # neúspěch - započítat pokus (ochrana proti hádání tokenu)
            con.execute("UPDATE tokens SET failed_attempts = failed_attempts + 1 "
                        "WHERE device_id=? AND used_at IS NULL AND revoked=0", (device_id,))
            if all(r["expires_at"] < now for r in rows):
                return None, "token expired"
            if all(r["failed_attempts"] >= max_failures for r in rows):
                return None, "token locked (too many failures)"
            return None, "invalid token"

    def consume_token(self, token_id: int) -> bool:
        """Atomické spotřebování tokenu - zabrání dvojímu použití i při souběhu."""
        with self.session() as con:
            cur = con.execute("UPDATE tokens SET used_at=? WHERE id=? AND used_at IS NULL AND revoked=0",
                              (now_ts(), token_id))
            return cur.rowcount == 1

    def device_status(self, device_id: str) -> str | None:
        with self.session() as con:
            r = con.execute("SELECT status FROM devices WHERE device_id=?", (device_id,)).fetchone()
            return r["status"] if r else None

    # ---- certifikáty ---------------------------------------------------------
    def record_cert(self, cert: x509.Certificate, device_id: str, method: str,
                    replaces: str | None = None) -> None:
        with self.session() as con:
            con.execute("BEGIN IMMEDIATE")
            con.execute("INSERT INTO certs(serial, device_id, not_before, not_after, issued_at, method) "
                        "VALUES (?,?,?,?,?,?)",
                        (serial_hex(cert), device_id, int(not_before(cert).timestamp()),
                         int(not_after(cert).timestamp()), now_ts(), method))
            if replaces:
                con.execute("UPDATE certs SET status='superseded', replaced_by=? "
                            "WHERE serial=? AND status='valid'", (serial_hex(cert), replaces))
            con.execute("COMMIT")

    def cert_status(self, serial: str) -> str | None:
        with self.session() as con:
            r = con.execute("SELECT status FROM certs WHERE serial=?", (serial,)).fetchone()
            return r["status"] if r else None

    def revoke_device(self, device_id: str) -> int:
        with self.session() as con:
            con.execute("UPDATE devices SET status='blocked' WHERE device_id=?", (device_id,))
            con.execute("UPDATE tokens SET revoked=1 WHERE device_id=? AND used_at IS NULL", (device_id,))
            cur = con.execute("UPDATE certs SET status='revoked' WHERE device_id=? AND status!='revoked'",
                              (device_id,))
            return cur.rowcount

    def unblock_device(self, device_id: str) -> None:
        with self.session() as con:
            con.execute("UPDATE devices SET status='active' WHERE device_id=?", (device_id,))

    # ---- audit ---------------------------------------------------------------
    def log_event(self, ip, device_id, op, result, detail="") -> None:
        try:
            with self.session() as con:
                con.execute("INSERT INTO events(ts, client_ip, device_id, operation, result, detail) "
                            "VALUES (?,?,?,?,?,?)", (now_ts(), ip, device_id, op, result, detail))
        except sqlite3.Error as e:          # audit nesmí shodit obsluhu požadavku
            LOG.error("audit log failed: %s", e)


# =============================================================================
#  Certifikační autorita - podepisování CSR
# =============================================================================
class CertificateAuthority:
    def __init__(self, cfg: configparser.ConfigParser):
        with open(cfg["ca"]["issuing_cert"], "rb") as f:
            self.cert = x509.load_pem_x509_certificate(f.read())
        with open(cfg["ca"]["issuing_key"], "rb") as f:
            self.key = serialization.load_pem_private_key(f.read(), password=None)
        with open(cfg["ca"]["root_cert"], "rb") as f:
            self.root = x509.load_pem_x509_certificate(f.read())
        self.org = cfg["ca"]["organization"]
        self.validity = dt.timedelta(minutes=cfg["policy"].getint("cert_validity_minutes"))
        self.skew = dt.timedelta(minutes=cfg["policy"].getint("clock_skew_minutes"))
        # odpověď /cacerts je statická - připravíme ji předem
        self.cacerts_pkcs7 = pkcs7.serialize_certificates([self.cert, self.root], serialization.Encoding.DER)

    @staticmethod
    def check_public_key(pub) -> str | None:
        """Vrací chybovou hlášku, pokud klíč nesplňuje politiku CA."""
        if isinstance(pub, ec.EllipticCurvePublicKey):
            if pub.curve.name not in ("secp256r1", "secp384r1"):
                return f"unsupported EC curve {pub.curve.name}"
            return None
        if isinstance(pub, rsa.RSAPublicKey):
            return None if pub.key_size >= 2048 else "RSA key shorter than 2048 bits"
        return "unsupported key type"

    def issue(self, csr: x509.CertificateSigningRequest, device_id: str) -> x509.Certificate:
        now = dt.datetime.now(UTC)
        pub = csr.public_key()
        is_rsa = isinstance(pub, rsa.RSAPublicKey)
        builder = (
            x509.CertificateBuilder()
            # Subjekt určuje politika CA, ne klient - z CSR se přebírá jen veřejný klíč
            .subject_name(x509.Name([
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, self.org),
                x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "IoT Gateways"),
                x509.NameAttribute(NameOID.COMMON_NAME, device_id),
            ]))
            .issuer_name(self.cert.subject)
            .public_key(pub)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - self.skew)
            .not_valid_after(now + self.validity)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=is_rsa,
                data_encipherment=False, key_agreement=False, key_cert_sign=False,
                crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(device_id)]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()),
                           critical=False)
        )
        return builder.sign(self.key, hashes.SHA256())

    @staticmethod
    def pkcs7_certs_only(certs: list[x509.Certificate]) -> bytes:
        return pkcs7.serialize_certificates(certs, serialization.Encoding.DER)


def b64_wrap(data: bytes) -> bytes:
    """Base64 zalomené po 64 znacích (Content-Transfer-Encoding: base64, RFC 7030 kap. 4)."""
    enc = base64.b64encode(data)
    return b"\n".join(enc[i:i + 64] for i in range(0, len(enc), 64)) + b"\n"


def parse_csr(body: bytes) -> x509.CertificateSigningRequest:
    """Tělo požadavku = base64(DER PKCS#10) dle RFC 7030; pro pohodlí akceptujeme i PEM."""
    text = body.strip()
    if text.startswith(b"-----BEGIN"):
        return x509.load_pem_x509_csr(text)
    der = base64.b64decode(b"".join(text.split()), validate=True)
    return x509.load_der_x509_csr(der)


# =============================================================================
#  HTTP(S) vrstva
# =============================================================================
class ESTHandler(BaseHTTPRequestHandler):
    server_version = "IoTLab-EST/1.0"
    sys_version = ""                     # neprozrazovat verzi Pythonu v hlavičce Server
    protocol_version = "HTTP/1.1"
    timeout = 15

    # --- pomocné metody -----------------------------------------------------
    @property
    def ctx(self) -> "ESTServer":
        return self.server  # type: ignore[return-value]

    @property
    def ip(self) -> str:
        return self.client_address[0]

    def log_message(self, fmt, *args):
        LOG.debug("%s - %s", self.ip, fmt % args)

    def send(self, code: int, body: bytes = b"", ctype: str = "text/plain; charset=utf-8",
             extra: dict | None = None) -> None:
        self.send_response(code)
        if body or code != 204:
            self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if body and self.command != "HEAD":
            self.wfile.write(body)

    def deny(self, code: int, op: str, device: str | None, reason: str, extra: dict | None = None):
        LOG.warning("%-15s %-14s device=%s -> %d %s", self.ip, op, device, code, reason)
        self.ctx.db.log_event(self.ip, device, op, "DENIED", reason)
        # tělo požadavku nemusí být přečtené -> spojení po odmítnutí raději uzavřít
        self.close_connection = True
        self.send(code, (reason + "\n").encode(), extra=dict(extra or {}, Connection="close"))

    def read_body(self) -> bytes | None:
        """Tělo požadavku - podporuje Content-Length i Transfer-Encoding: chunked
        (chunked posílají např. klienti v Go, mj. referenční GlobalSign estclient)."""
        try:
            if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
                data = b""
                while True:
                    size = int(self.rfile.readline(64).split(b";")[0].strip(), 16)
                    if size == 0:
                        while self.rfile.readline(1024) not in (b"\r\n", b"\n", b""):
                            pass                                  # případné trailery
                        break
                    if len(data) + size > MAX_BODY:
                        return None
                    data += self.rfile.read(size)
                    self.rfile.readline(8)                        # CRLF za blokem
                return data or None
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None
        if length <= 0 or length > MAX_BODY:
            return None
        return self.rfile.read(length)

    def peer_cert(self) -> x509.Certificate | None:
        """Klientský certifikát ověřený už v TLS handshaku (řetěz, platnost, podpis)."""
        der = self.connection.getpeercert(binary_form=True)
        return x509.load_der_x509_certificate(der) if der else None

    def basic_auth(self) -> tuple[str, str] | None:
        h = self.headers.get("Authorization", "")
        if not h.lower().startswith("basic "):
            return None
        try:
            user, _, pwd = base64.b64decode(h[6:].strip()).decode().partition(":")
        except (binascii.Error, UnicodeDecodeError):
            return None
        return user, pwd

    # --- směrování ----------------------------------------------------------
    def do_GET(self):
        routes = {
            "/.well-known/est/cacerts": self.est_cacerts,
            "/.well-known/est/csrattrs": self.est_csrattrs,
            "/api/v1/health": self.api_health,
            "/api/v1/whoami": self.api_whoami,
        }
        self.dispatch(routes)

    def do_POST(self):
        routes = {
            "/.well-known/est/simpleenroll": self.est_simpleenroll,
            "/.well-known/est/simplereenroll": self.est_simplereenroll,
        }
        self.dispatch(routes)

    def dispatch(self, routes):
        handler = routes.get(self.path.split("?")[0])
        if handler is None:
            self.send(404, b"not found\n")
            return
        try:
            handler()
        except Exception as e:  # noqa: BLE001 - server nesmí spadnout kvůli jednomu požadavku
            LOG.exception("internal error on %s", self.path)
            self.ctx.db.log_event(self.ip, None, self.path, "ERROR", str(e))
            self.send(500, b"internal server error\n")

    # --- EST operace --------------------------------------------------------
    def est_cacerts(self):
        LOG.info("%-15s %-14s -> 200", self.ip, "cacerts")
        self.ctx.db.log_event(self.ip, None, "cacerts", "OK")
        self.send(200, b64_wrap(self.ctx.ca.cacerts_pkcs7), "application/pkcs7-mime",
                  {"Content-Transfer-Encoding": "base64"})

    def est_csrattrs(self):
        # politika CA si subjekt určuje sama, klient nemusí posílat nic speciálního
        self.send(204)

    def est_simpleenroll(self):
        op = "simpleenroll"
        auth = self.basic_auth()
        if auth is None:
            return self.deny(401, op, None, "authentication required",
                             {"WWW-Authenticate": 'Basic realm="EST bootstrap"'})
        device_id, token = auth
        if not DEVICE_ID_RE.match(device_id):
            return self.deny(401, op, device_id, "invalid device id")
        if self.ctx.db.device_status(device_id) == "blocked":
            return self.deny(403, op, device_id, "device is blocked")

        pol = self.ctx.cfg["policy"]
        token_id, reason = self.ctx.db.check_token(device_id, token, pol.getint("token_max_failures"))
        if token_id is None:
            return self.deny(401, op, device_id, reason,
                             {"WWW-Authenticate": 'Basic realm="EST bootstrap"'})

        body = self.read_body()
        if body is None:
            return self.deny(400, op, device_id, "missing or oversized body")
        try:
            csr = parse_csr(body)
        except Exception:  # noqa: BLE001
            return self.deny(400, op, device_id, "malformed PKCS#10 request")
        # Proof-of-Possession: CSR musí být podepsaný privátním klíčem k veřejnému klíči v něm
        if not csr.is_signature_valid:
            return self.deny(400, op, device_id, "CSR signature invalid (no proof of possession)")
        if cert_cn(csr) != device_id:
            return self.deny(400, op, device_id, f"CSR CN '{cert_cn(csr)}' does not match device id")
        err = CertificateAuthority.check_public_key(csr.public_key())
        if err:
            return self.deny(400, op, device_id, err)

        # token se spotřebuje až teď - atomicky, druhé použití selže
        if not self.ctx.db.consume_token(token_id):
            return self.deny(401, op, device_id, "token already used")

        cert = self.ctx.ca.issue(csr, device_id)
        self.ctx.db.record_cert(cert, device_id, "enroll")
        detail = f"serial={serial_hex(cert)} not_after={not_after(cert):%Y-%m-%d %H:%M:%S}Z"
        LOG.info("%-15s %-14s device=%s -> 200 %s", self.ip, op, device_id, detail)
        self.ctx.db.log_event(self.ip, device_id, op, "OK", detail)
        self.send_certs(cert)

    def est_simplereenroll(self):
        op = "simplereenroll"
        old = self.peer_cert()
        if old is None:
            return self.deny(401, op, None, "client certificate required (mTLS)")
        device_id = cert_cn(old) or ""
        old_serial = serial_hex(old)

        if self.ctx.db.device_status(device_id) != "active":
            return self.deny(403, op, device_id, "device is blocked or unknown")
        status = self.ctx.db.cert_status(old_serial)
        if status not in ("valid", "superseded"):
            # superseded povolujeme kvůli opakování, když se klientovi ztratila odpověď
            return self.deny(403, op, device_id, f"certificate {old_serial} status={status}")

        body = self.read_body()
        if body is None:
            return self.deny(400, op, device_id, "missing or oversized body")
        try:
            csr = parse_csr(body)
        except Exception:  # noqa: BLE001
            return self.deny(400, op, device_id, "malformed PKCS#10 request")
        if not csr.is_signature_valid:
            return self.deny(400, op, device_id, "CSR signature invalid (no proof of possession)")
        # RFC 7030 kap. 4.2.2: subjekt v CSR musí odpovídat obnovovanému certifikátu
        if cert_cn(csr) != device_id:
            return self.deny(400, op, device_id, "CSR subject differs from current certificate")
        err = CertificateAuthority.check_public_key(csr.public_key())
        if err:
            return self.deny(400, op, device_id, err)

        cert = self.ctx.ca.issue(csr, device_id)
        self.ctx.db.record_cert(cert, device_id, "reenroll", replaces=old_serial)
        rekey = csr.public_key().public_bytes(serialization.Encoding.DER,
                                              serialization.PublicFormat.SubjectPublicKeyInfo) != \
            old.public_key().public_bytes(serialization.Encoding.DER,
                                          serialization.PublicFormat.SubjectPublicKeyInfo)
        detail = (f"old={old_serial} new={serial_hex(cert)} rekey={'yes' if rekey else 'no'} "
                  f"not_after={not_after(cert):%Y-%m-%d %H:%M:%S}Z")
        LOG.info("%-15s %-14s device=%s -> 200 %s", self.ip, op, device_id, detail)
        self.ctx.db.log_event(self.ip, device_id, op, "OK", detail)
        self.send_certs(cert)

    def send_certs(self, cert: x509.Certificate):
        body = b64_wrap(CertificateAuthority.pkcs7_certs_only([cert]))
        self.send(200, body, "application/pkcs7-mime; smime-type=certs-only",
                  {"Content-Transfer-Encoding": "base64"})

    # --- doplňkové REST API -------------------------------------------------
    def send_json(self, code: int, obj: dict):
        self.send(code, (json.dumps(obj, indent=2, ensure_ascii=False) + "\n").encode(), "application/json")

    def api_health(self):
        self.send_json(200, {
            "status": "ok",
            "ca": self.ctx.ca.cert.subject.rfc4514_string(),
            "ca_not_after": not_after(self.ctx.ca.cert).isoformat(),
            "cert_validity_minutes": self.ctx.cfg["policy"].getint("cert_validity_minutes"),
            "time": dt.datetime.now(UTC).isoformat(timespec="seconds"),
        })

    def api_whoami(self):
        """Ukázka využití certifikátu - služba přístupná jen s aktuálním certifikátem."""
        cert = self.peer_cert()
        if cert is None:
            return self.deny(401, "whoami", None, "client certificate required")
        device_id, serial = cert_cn(cert), serial_hex(cert)
        status = self.ctx.db.cert_status(serial)
        if status != "valid" or self.ctx.db.device_status(device_id or "") != "active":
            return self.deny(403, "whoami", device_id, f"certificate status={status}")
        self.ctx.db.log_event(self.ip, device_id, "whoami", "OK", f"serial={serial}")
        self.send_json(200, {
            "device_id": device_id,
            "serial": serial,
            "not_after": not_after(cert).isoformat(),
            "seconds_left": int((not_after(cert) - dt.datetime.now(UTC)).total_seconds()),
            "message": "Autentizace klientským certifikátem proběhla úspěšně.",
        })


class ESTServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, cfg: configparser.ConfigParser):
        self.cfg = cfg
        self.db = Database(cfg["db"]["path"])
        self.db.init()
        self.ca = CertificateAuthority(cfg)

        s = cfg["server"]
        super().__init__((s["listen"], s.getint("port")), ESTHandler)

        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        tls.load_cert_chain(s["tls_cert"], s["tls_key"])
        # klientský certifikát je volitelný (enroll ho nemá), ale pokud ho klient pošle,
        # musí být vydán naší CA a platný - jinak TLS handshake selže
        tls.verify_mode = ssl.CERT_OPTIONAL
        tls.load_verify_locations(cfg["ca"]["root_cert"])
        tls.load_verify_locations(cfg["ca"]["issuing_cert"])
        self.socket = tls.wrap_socket(self.socket, server_side=True, do_handshake_on_connect=False)

    def finish_request(self, request, client_address):
        # TLS handshake až ve vlákně obsluhy, aby pomalý klient neblokoval ostatní
        request.settimeout(ESTHandler.timeout)
        try:
            request.do_handshake()
        except (ssl.SSLError, OSError) as e:
            msg = getattr(e, "verify_message", None) or getattr(e, "reason", None) or str(e)
            LOG.warning("%-15s %-14s TLS handshake failed: %s", client_address[0], "tls", msg)
            self.db.log_event(client_address[0], None, "tls-handshake", "DENIED", str(msg))
            return
        super().finish_request(request, client_address)


def main():
    ap = argparse.ArgumentParser(description="EST (RFC 7030) server pro IoT laboratoř")
    ap.add_argument("-c", "--config", help="konfigurace (výchozí /etc/est-server/est-server.conf)")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)-7s %(message)s", stream=sys.stdout)
    cfg = load_config(args.config or DEFAULT_CONFIG_PATH)
    srv = ESTServer(cfg)
    s = cfg["server"]
    LOG.info("EST server naslouchá na https://%s:%s/.well-known/est/ (platnost cert. %s min)",
             s["listen"], s["port"], cfg["policy"]["cert_validity_minutes"])
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        LOG.info("ukončuji")


if __name__ == "__main__":
    main()
