#!/usr/bin/env python3
"""
est_admin.py - správa EST serveru z příkazové řádky (VM1).

  est-admin token create iot-gw01 [--ttl 24]   vytvoří jednorázový bootstrap token
  est-admin token list                         přehled tokenů
  est-admin certs [--device iot-gw01]          vydané certifikáty
  est-admin revoke iot-gw01                    zablokuje zařízení a zneplatní jeho certifikáty
  est-admin unblock iot-gw01                   odblokuje zařízení (pak je potřeba nový token)
  est-admin events [-n 30]                     auditní log
  est-admin fingerprint                        otisk Root CA pro konfiguraci brány
"""
import argparse
import datetime as dt
import os
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
from est_server import DEFAULT_CONFIG_PATH, DEVICE_ID_RE, Database, load_config, now_ts  # noqa: E402


def fmt(ts):
    if ts is None:
        return "-"
    return dt.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def table(rows, headers):
    rows = [[str(c) for c in r] for r in rows]
    widths = [max(len(h), *(len(r[i]) for r in rows)) if rows else len(h) for i, h in enumerate(headers)]
    line = "  ".join(h.ljust(w) for h, w in zip(headers, widths)).rstrip()
    print(line)
    print("-" * len(line))
    for r in rows:
        print("  ".join(c.ljust(w) for c, w in zip(r, widths)).rstrip())
    if not rows:
        print("(žádné záznamy)")


def main():
    ap = argparse.ArgumentParser(prog="est-admin", description="Správa EST serveru")
    ap.add_argument("-c", "--config", help="konfigurace (výchozí /etc/est-server/est-server.conf)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    t = sub.add_parser("token", help="jednorázové bootstrap tokeny")
    tsub = t.add_subparsers(dest="tcmd", required=True)
    tc = tsub.add_parser("create")
    tc.add_argument("device_id")
    tc.add_argument("--ttl", type=float, help="platnost tokenu v hodinách")
    tsub.add_parser("list")

    c = sub.add_parser("certs", help="vydané certifikáty")
    c.add_argument("--device")
    c.add_argument("-n", type=int, default=20)

    r = sub.add_parser("revoke", help="zablokovat zařízení")
    r.add_argument("device_id")
    u = sub.add_parser("unblock", help="odblokovat zařízení")
    u.add_argument("device_id")

    e = sub.add_parser("events", help="auditní log")
    e.add_argument("-n", type=int, default=30)
    e.add_argument("--device")

    sub.add_parser("fingerprint", help="SHA-256 otisk Root CA")

    args = ap.parse_args()
    cfg = load_config(args.config or DEFAULT_CONFIG_PATH)
    db = Database(cfg["db"]["path"])
    db.init()

    if args.cmd == "token" and args.tcmd == "create":
        if not DEVICE_ID_RE.match(args.device_id):
            sys.exit("Neplatné ID zařízení (povoleno: a-z, 0-9, '.', '-', max 63 znaků)")
        ttl = args.ttl if args.ttl else cfg["policy"].getfloat("token_ttl_hours")
        token = db.create_token(args.device_id, ttl)
        print(f"Zařízení : {args.device_id}")
        print(f"Token    : {token}")
        print(f"Platnost : {ttl:g} h, jednorázový (po prvním použití propadá)")
        print("Token se ukládá jen jako SHA-256 hash - znovu ho zobrazit nelze.")

    elif args.cmd == "token" and args.tcmd == "list":
        with db.session() as con:
            rows = con.execute("SELECT * FROM tokens ORDER BY id DESC LIMIT 30").fetchall()
        now = now_ts()

        def state(x):
            if x["used_at"]:
                return "USED"
            if x["revoked"]:
                return "REVOKED"
            if x["expires_at"] < now:
                return "EXPIRED"
            if x["failed_attempts"] >= cfg["policy"].getint("token_max_failures"):
                return "LOCKED"
            return "ACTIVE"
        table([[x["id"], x["device_id"], state(x), fmt(x["created_at"]), fmt(x["expires_at"]),
                fmt(x["used_at"]), x["failed_attempts"]] for x in rows],
              ["ID", "ZAŘÍZENÍ", "STAV", "VYTVOŘEN", "EXPIRUJE", "POUŽIT", "CHYB"])

    elif args.cmd == "certs":
        q, p = "SELECT * FROM certs", []
        if args.device:
            q += " WHERE device_id=?"
            p.append(args.device)
        q += " ORDER BY issued_at DESC LIMIT ?"
        p.append(args.n)
        with db.session() as con:
            rows = con.execute(q, p).fetchall()
        now = now_ts()
        table([[x["serial"][:16] + "…", x["device_id"], x["method"],
                x["status"] if x["not_after"] > now else x["status"] + "/expired",
                fmt(x["issued_at"]), fmt(x["not_after"])] for x in rows],
              ["SÉRIOVÉ Č.", "ZAŘÍZENÍ", "METODA", "STAV", "VYDÁN", "PLATNÝ DO"])

    elif args.cmd == "revoke":
        n = db.revoke_device(args.device_id)
        db.log_event("local", args.device_id, "admin-revoke", "OK", f"{n} certs revoked")
        print(f"Zařízení {args.device_id} zablokováno, zneplatněno certifikátů: {n}")

    elif args.cmd == "unblock":
        db.unblock_device(args.device_id)
        db.log_event("local", args.device_id, "admin-unblock", "OK")
        print(f"Zařízení {args.device_id} odblokováno. Pro nové zařazení vytvoř token.")

    elif args.cmd == "events":
        q, p = "SELECT * FROM events", []
        if args.device:
            q += " WHERE device_id=?"
            p.append(args.device)
        q += " ORDER BY id DESC LIMIT ?"
        p.append(args.n)
        with db.session() as con:
            rows = con.execute(q, p).fetchall()[::-1]
        table([[fmt(x["ts"]), x["client_ip"] or "-", x["device_id"] or "-", x["operation"],
                x["result"], x["detail"] or ""] for x in rows],
              ["ČAS", "IP", "ZAŘÍZENÍ", "OPERACE", "VÝSLEDEK", "DETAIL"])

    elif args.cmd == "fingerprint":
        with open(cfg["ca"]["root_cert"], "rb") as f:
            root = x509.load_pem_x509_certificate(f.read())
        fp = root.fingerprint(hashes.SHA256()).hex(":").upper()
        print(f"{root.subject.rfc4514_string()}")
        print(f"SHA256 Fingerprint={fp}")


if __name__ == "__main__":
    main()
