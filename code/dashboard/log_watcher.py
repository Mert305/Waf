"""
Pasif log izleyici — Docker'daki ModSecurity konteynerinin stdout'unu (Nginx
access + error log) dinler. Tarayıcıdan / curl'den Juice Shop'a yapılan her
istek dashboard'un geçmişine düşer.

Çalışma:
  - `docker logs -f waf-modsecurity` alt sürecini başlatır
  - Her satırı parse eder
  - Access log satırlarını CRS+ML'den geçirir
  - ModSecurity error log satırlarındaki kural ID'lerini eşler ve karara ekler
"""
from __future__ import annotations

import re
import subprocess
import threading
import time
from typing import Callable


# Standart Nginx combined access log formatı
ACCESS_RE = re.compile(
    r'(?P<ip>[\d.:a-f]+)\s+-\s+\S+\s+\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<method>\w+)\s+(?P<url>[^\s"]+)\s+HTTP/[\d.]+"\s+'
    r'(?P<status>\d+)\s+(?P<bytes>\d+)\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)"'
)

# ModSecurity error log satırlarından kural ID'lerini çıkar
MODSEC_ID_RE = re.compile(r'\[id "(\d+)"\]')
MODSEC_MSG_RE = re.compile(r'\[msg "([^"]+)"\]')
MODSEC_URI_RE = re.compile(r'\[uri "([^"]+)"\]')


class LogWatcher:
    """Docker konteyner log'larını arka planda dinleyen iş parçası."""

    def __init__(self, container: str, on_request: Callable[[dict], None]):
        self.container = container
        self.on_request = on_request
        self.proc: subprocess.Popen | None = None
        self.thread: threading.Thread | None = None
        # Son N satır ModSecurity error log'u — access satırına karşılık eşlemek için
        self._pending_modsec: dict[str, dict] = {}
        self._lock = threading.Lock()

    def start(self):
        self.thread = threading.Thread(target=self._run, daemon=True,
                                        name="log-watcher")
        self.thread.start()

    def _run(self):
        # Sonsuz döngü: bağlantı koparsa yeniden bağlan
        while True:
            try:
                self.proc = subprocess.Popen(
                    ["docker", "logs", "-f", "--tail", "0", self.container],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    bufsize=1,
                )
                assert self.proc.stdout is not None
                for line in self.proc.stdout:
                    self._handle(line)
            except Exception as exc:
                print(f"[log-watcher] hata: {exc}", flush=True)
            time.sleep(2)  # yeniden bağlanmadan önce kısa bekleme

    def _handle(self, line: str):
        line = line.rstrip()
        if not line:
            return

        # ModSecurity error log mu?
        if "ModSecurity:" in line and "Access denied" in line:
            uri_m = MODSEC_URI_RE.search(line)
            ids = MODSEC_ID_RE.findall(line)
            msgs = MODSEC_MSG_RE.findall(line)
            if uri_m:
                uri = uri_m.group(1)
                with self._lock:
                    self._pending_modsec[uri] = {
                        "rule_ids": [int(i) for i in ids],
                        "messages": msgs,
                    }
            return

        # Access log mu?
        m = ACCESS_RE.search(line)
        if not m:
            return

        d = m.groupdict()
        # Static asset gürültüsünü ele: socket.io polling, sayısız .js/.css/.png
        url = d["url"]
        if "/socket.io/" in url:
            return
        # css/js/font/image — temel akışı boğmaması için (isteğe bağlı)
        skip_ext = (".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg",
                    ".woff", ".woff2", ".ttf", ".ico", ".map")
        if any(url.split("?", 1)[0].endswith(ext) for ext in skip_ext) \
                and d["status"] not in {"403", "406"}:
            return

        # ModSec eşleşmesini al
        with self._lock:
            mod = self._pending_modsec.pop(url, None)

        try:
            status = int(d["status"])
        except ValueError:
            status = 0

        entry = {
            "method": d["method"],
            "url": url,
            "ip": d["ip"],
            "ua": d["ua"][:80],
            "status": status,
            "blocked_live": status in (403, 406, 501),
            "modsec": mod,
        }
        try:
            self.on_request(entry)
        except Exception as exc:
            print(f"[log-watcher] on_request hata: {exc}", flush=True)
