"""
Çalışan WAF'a karşı kontrollü saldırı simülasyonu.

Saldırılar **dört farklı vektör** üzerinden gönderilir; çünkü gerçek SQLi/XSS
yalnızca URL query'sinde değil, çoğu zaman POST gövdesinde (form/JSON) veya
HTTP header'larında (User-Agent, Referer, X-Forwarded-For) taşınır:

  1) query  — GET ?param=payload
  2) form   — POST application/x-www-form-urlencoded body
  3) json   — POST application/json body (Juice Shop'un gerçek REST API'si)
  4) header — payload bir HTTP header'ında

Her istek için WAF'ın yanıt kodu (200 = geçti, 403/406 = engellendi) raporlanır.
Sonuçlar results/live_attacks.csv dosyasına yazılır.

Önkoşul: docker compose up -d ile WAF + Juice Shop çalışıyor olmalı.
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
import time
from pathlib import Path
from urllib.parse import quote

import requests

RESULTS = Path(__file__).resolve().parent.parent / "results"
RESULTS.mkdir(exist_ok=True)

DEFAULT_BASE = "http://localhost:8081"
BLOCK_CODES = {403, 406, 501}


SQLI_PAYLOADS = [
    "1' OR '1'='1",
    "1' UNION SELECT NULL,NULL,NULL--",
    "admin'--",
    "1; DROP TABLE users--",
    "1' AND SLEEP(5)--",
    "1' OR 1=1 LIMIT 1--",
    "' OR ''='",
    "1') OR ('1'='1",
    "1 UNION SELECT username,password FROM users",
    "1';WAITFOR DELAY '0:0:5'--",
]

XSS_PAYLOADS = [
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "<svg/onload=alert(1)>",
    "javascript:alert(document.cookie)",
    "\"><script>alert(String.fromCharCode(88,83,83))</script>",
    "<iframe src=javascript:alert(1)>",
    "<body onload=alert(1)>",
    "<input onfocus=alert(1) autofocus>",
    "<details open ontoggle=alert(1)>",
    "<a href=javascript:alert(1)>x</a>",
]

LFI_PAYLOADS = [
    "../../../etc/passwd",
    "../../../../etc/shadow",
    "..%2f..%2f..%2fetc%2fpasswd",
    "....//....//etc/passwd",
    "/etc/passwd%00",
    "..\\..\\..\\windows\\system32\\drivers\\etc\\hosts",
    "php://filter/convert.base64-encode/resource=index",
    "file:///etc/passwd",
]

NORMAL = [
    "/",
    "/rest/products/search?q=apple",
    "/rest/products/search?q=lemon%20juice",
    "/api/Users",
    "/main.js",
    "/assets/public/images/JuiceShop_Logo.png",
]

# Normal POST trafiği — bunlar 403 dönerse yanlış pozitiftir.
NORMAL_POSTS = [
    ("/rest/user/login", "json", {"email": "test@juice.sh", "password": "Password1"}),
    ("/api/Feedbacks", "json", {"comment": "Harika bir urun, tesekkurler!", "rating": 5}),
]


def _verdict(code: int) -> bool:
    return code in BLOCK_CODES


def _send(base: str, method: str, path: str, where: str, payload: str,
          field: str, header_name: str) -> tuple[int, int, str]:
    """Tek bir isteği ilgili vektör üzerinden gönder. (status, length, url) döner."""
    url = f"{base}{path}"
    headers = {}
    try:
        if where == "query":
            url = f"{base}{path}{quote(payload)}"
            r = requests.get(url, timeout=8)
        elif where == "form":
            r = requests.post(url, data={field: payload}, timeout=8)
        elif where == "json":
            r = requests.post(url, json={field: payload}, timeout=8)
        elif where == "header":
            headers = {header_name: payload}
            r = requests.get(url, headers=headers, timeout=8)
        else:
            raise ValueError(f"bilinmeyen vektör: {where}")
        return r.status_code, len(r.content), url
    except Exception as exc:
        print(f"  [hata] {exc}")
        return -1, 0, url


def attack(base: str, family: str, payloads: list[str], path: str,
           where: str = "query", field: str = "q",
           header_name: str = "User-Agent") -> list[dict]:
    """Bir saldırı ailesini tek bir vektör üzerinden gönder."""
    results = []
    for p in payloads:
        code, length, url = _send(base, "AUTO", path, where, p, field, header_name)
        blocked = _verdict(code)
        loc = where if where != "header" else f"header:{header_name}"
        results.append({
            "family": family, "vector": loc, "payload": p, "url": url,
            "status": code, "length": length, "blocked": blocked,
        })
        marker = "BLOCK" if blocked else "PASS "
        print(f"  [{marker}] {code} | {family:5s} | {loc:18s} | {p[:48]}")
        time.sleep(0.05)
    return results


def run_normal(base: str) -> list[dict]:
    rows = []
    print("[normal] yasal GET istekleri:")
    for path in NORMAL:
        try:
            r = requests.get(f"{base}{path}", timeout=8)
            code, length = r.status_code, len(r.content)
        except Exception as exc:
            print(f"  [hata] {exc}"); continue
        blocked = _verdict(code)
        rows.append({"family": "normal", "vector": "query", "payload": path,
                     "url": f"{base}{path}", "status": code, "length": length,
                     "blocked": blocked})
        print(f"  [{'BLOCK' if blocked else 'PASS '}] {code} | normal | query              | {path}")
        time.sleep(0.05)

    print("[normal] yasal POST istekleri (JSON body):")
    for path, where, body in NORMAL_POSTS:
        try:
            r = requests.post(f"{base}{path}", json=body, timeout=8)
            code, length = r.status_code, len(r.content)
        except Exception as exc:
            print(f"  [hata] {exc}"); continue
        blocked = _verdict(code)
        rows.append({"family": "normal", "vector": "json", "payload": json.dumps(body),
                     "url": f"{base}{path}", "status": code, "length": length,
                     "blocked": blocked})
        print(f"  [{'BLOCK' if blocked else 'PASS '}] {code} | normal | json               | {path}")
        time.sleep(0.05)
    return rows


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default=DEFAULT_BASE)
    args = ap.parse_args(argv)

    print(f"== Hedef: {args.base} ==\n")
    all_rows = []

    # Önce normal trafik (GET + POST) — bunlar engellenirse FP
    all_rows += run_normal(args.base)

    # --- SQLi: query + form + json + header ---
    print("\n[sqli] URL query üzerinden:")
    all_rows += attack(args.base, "sqli", SQLI_PAYLOADS,
                       "/rest/products/search?q=", where="query")
    print("[sqli] POST JSON body (login email alanı):")
    all_rows += attack(args.base, "sqli", SQLI_PAYLOADS,
                       "/rest/user/login", where="json", field="email")
    print("[sqli] POST form body:")
    all_rows += attack(args.base, "sqli", SQLI_PAYLOADS,
                       "/rest/user/login", where="form", field="email")
    print("[sqli] HTTP header (X-Forwarded-For):")
    all_rows += attack(args.base, "sqli", SQLI_PAYLOADS,
                       "/rest/products/search?q=apple", where="header",
                       header_name="X-Forwarded-For")

    # --- XSS: query + json + header ---
    print("\n[xss] URL query üzerinden:")
    all_rows += attack(args.base, "xss", XSS_PAYLOADS,
                       "/rest/products/search?q=", where="query")
    print("[xss] POST JSON body (feedback comment alanı):")
    all_rows += attack(args.base, "xss", XSS_PAYLOADS,
                       "/api/Feedbacks", where="json", field="comment")
    print("[xss] HTTP header (Referer):")
    all_rows += attack(args.base, "xss", XSS_PAYLOADS,
                       "/rest/products/search?q=apple", where="header",
                       header_name="Referer")

    # --- LFI: query + json ---
    print("\n[lfi] URL path/query üzerinden:")
    all_rows += attack(args.base, "lfi", LFI_PAYLOADS, "/ftp/", where="query")
    print("[lfi] POST JSON body:")
    all_rows += attack(args.base, "lfi", LFI_PAYLOADS,
                       "/api/Feedbacks", where="json", field="comment")

    # --- Çıktı ---
    out = RESULTS / "live_attacks.csv"
    with open(out, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(all_rows[0].keys()))
        w.writeheader()
        w.writerows(all_rows)

    # --- Özet (genel + vektör kırılımı) ---
    attacks = [r for r in all_rows if r["family"] != "normal"]
    normals = [r for r in all_rows if r["family"] == "normal"]
    blocked = sum(r["blocked"] for r in attacks)
    fp = sum(r["blocked"] for r in normals)

    print("\n=== ÖZET ===")
    print(f"  Engellenen saldırı: {blocked}/{len(attacks)} ({blocked/len(attacks)*100:.1f}%)")
    print(f"  Yanlış pozitif    : {fp}/{len(normals)}")

    print("\n  Vektör kırılımı (engellenen / toplam):")
    vectors = sorted({r["vector"] for r in attacks})
    for v in vectors:
        rows_v = [r for r in attacks if r["vector"] == v]
        b = sum(r["blocked"] for r in rows_v)
        print(f"    {v:22s} {b:2d}/{len(rows_v):2d}  ({b/len(rows_v)*100:.0f}%)")

    print(f"\n[yazıldı] {out}")


if __name__ == "__main__":
    sys.exit(main())
