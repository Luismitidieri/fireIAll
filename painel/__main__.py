import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from shutil import which
import sqlite3
import sys
from threading import Event, Thread
from time import monotonic
from urllib.parse import parse_qs, urlsplit

from .dados import PERIODS, ROOT, PolicyHistory, dashboard, sources_version, traffic_log_path


ASSETS = {
    "/": ("index.html", "text/html"),
    "/painel.css": ("painel.css", "text/css"),
    "/painel.js": ("painel.js", "application/javascript"),
}


class DashboardHandler(BaseHTTPRequestHandler):
    def send_content(self, status, kind, body):
        self.send_response(status)
        self.send_header("Content-Type", f"{kind}; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, status, value):
        body = json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8")
        self.send_content(status, "application/json", body)

    def send_updates(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()

        options = self.server.options
        journal_available = not options.demo and which("journalctl") is not None
        version = sources_version(options)
        last_data = last_write = monotonic()
        try:
            self.wfile.write(b"retry: 2000\n\ndata: {}\n\n")
            self.wfile.flush()
            while not self.server.stopped.wait(1):
                now = monotonic()
                current = sources_version(options)
                cadence = 3 if journal_available and traffic_log_path(options) is None else 30
                if current != version or now - last_data >= cadence:
                    self.wfile.write(b"data: {}\n\n")
                    self.wfile.flush()
                    last_data = last_write = now
                    version = current
                elif now - last_write >= 10:
                    self.wfile.write(b": conectado\n\n")
                    self.wfile.flush()
                    last_write = now
        except (BrokenPipeError, ConnectionResetError):
            return

    def do_GET(self):
        if self.headers.get("Host", "").split(":", 1)[0].lower() not in ("localhost", "127.0.0.1"):
            self.send_json(403, {"erro": "Use o endereço local do painel."})
            return
        request = urlsplit(self.path)
        asset = ASSETS.get(request.path)
        if asset:
            filename, kind = asset
            self.send_content(200, kind, (Path(__file__).parent / filename).read_bytes())
            return
        if request.path == "/api/atualizacoes":
            self.send_updates()
            return
        if request.path != "/api/visao":
            self.send_json(404, {"erro": "Página indisponível."})
            return
        period = parse_qs(request.query).get("periodo", ["24h"])[0]
        if period not in PERIODS:
            self.send_json(400, {"erro": "Período inválido."})
            return
        try:
            snapshot = dashboard(self.server.options, self.server.history, period)
            self.send_json(200, snapshot)
        except (OSError, sqlite3.Error, ValueError) as error:
            print(f"Erro na leitura do painel: {error}", file=sys.stderr)
            self.send_json(500, {"erro": "O painel não conseguiu atualizar os dados."})

    def log_message(self, format, *args):
        if self.path.startswith(("/api/visao", "/api/atualizacoes")):
            return
        super().log_message(format, *args)


def watch_policies(history, stopped):
    while not stopped.wait(5):
        try:
            history.capture()
        except (OSError, sqlite3.Error, ValueError) as error:
            print(f"Erro no histórico de políticas: {error}", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description="Painel local do fireIAll")
    parser.add_argument("--porta", type=int, default=8765)
    parser.add_argument("--trafego", type=Path, help="exportação do journalctl em JSONL")
    parser.add_argument("--eve", type=Path, action="append", help="caminho do EVE JSON (pode ser repetido)")
    parser.add_argument("--zeek-sites-dir", type=Path, help="diretório com os logs JSON de sites do Zeek")
    parser.add_argument("--ia", type=Path, default=ROOT / "dados-gateway/alertas", help="arquivo ou diretório JSONL")
    parser.add_argument("--banco", type=Path, default=ROOT / "dados-gateway/painel/historico.sqlite3")
    parser.add_argument("--politicas-dir", type=Path, default=ROOT / "gateway")
    parser.add_argument("--registrar-politicas", action="store_true", help="registra as revisões atuais e encerra")
    parser.add_argument("--demo", action="store_true", help="exibe dados simulados")
    args = parser.parse_args()
    if not 0 <= args.porta <= 65535:
        parser.error("--porta precisa estar entre 0 e 65535")
    if args.demo and args.registrar_politicas:
        parser.error("--registrar-politicas usa o histórico real")
    if args.eve is None:
        args.eve = [ROOT / f"dados-suricata/{mode}/eve.json" for mode in ("ids", "ips")]
    try:
        history = None if args.demo else PolicyHistory(args.banco, args.politicas_dir)
        if history:
            revisions = history.capture()
            if args.registrar_politicas:
                print(f"{revisions} revisões registradas.")
                return
        with ThreadingHTTPServer(("127.0.0.1", args.porta), DashboardHandler) as server:
            server.options = args
            server.history = history
            stopped = Event()
            server.stopped = stopped
            watcher = None
            if history:
                watcher = Thread(target=watch_policies, args=(history, stopped), daemon=True)
                watcher.start()
            print(f"fireIAll em http://127.0.0.1:{server.server_port}", flush=True)
            try:
                server.serve_forever()
            finally:
                stopped.set()
                if watcher:
                    watcher.join()
    except KeyboardInterrupt:
        pass
    except (OSError, sqlite3.Error, ValueError) as error:
        parser.exit(2, f"Erro: {error}\n")


if __name__ == "__main__":
    main()
