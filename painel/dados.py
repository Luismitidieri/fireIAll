from collections import Counter
from contextlib import closing
from datetime import datetime, timezone
from difflib import unified_diff
from hashlib import sha256
import json
from math import isfinite
from pathlib import Path
from random import Random
import re
from shutil import which
import sqlite3
import subprocess


ROOT = Path(__file__).resolve().parents[1]
PERIODS = {"5m": 300, "1h": 3600, "6h": 21600, "24h": 86400, "7d": 604800}
EVENT_GROUP = {
    "permitido": "trafego", "bloqueado": "trafego", "suricata": "alertas", "ia": "alertas",
    "tls": "sites", "http": "sites", "dns": "sites",
}
POLICIES = ("politica.nft", "suricata-ips.nft")
PREFIXES = {
    "FIA_ALLOW_WEB": ("permitido", "Saída web"),
    "FIA_ALLOW_DNS": ("permitido", "Resolvedor DNS"),
    "FIA_DROP_FORWARD": ("bloqueado", "Descarte no encaminhamento"),
}
KERNEL_PREFIX = re.compile(r"\b(FIA_ALLOW_WEB|FIA_ALLOW_DNS|FIA_DROP_FORWARD)\s")
KERNEL_FIELDS = re.compile(r"(?:^|\s)(SRC|DST|SPT|DPT|PROTO|IN|OUT)=([^\s]+)")
DOMAIN_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
ZEEK_SITE_LOGS = {
    "ssl.log": ("tls", "server_name"), "quic.log": ("tls", "server_name"),
    "http.log": ("http", "host"), "dns.log": ("dns", "query"),
}
MAX_LOG_BYTES = 8 * 1024 * 1024


def epoch(value):
    if not isinstance(value, str):
        return 0
    try:
        value = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", value.replace("Z", "+00:00"))
        parsed = datetime.fromisoformat(value)
        return parsed.timestamp() if parsed.tzinfo else 0
    except (ValueError, OverflowError, OSError):
        return 0


def traffic_event(row):
    message = row.get("MESSAGE")
    prefix = KERNEL_PREFIX.search(message) if isinstance(message, str) else None
    if prefix is None:
        return None
    try:
        when = int(row["__REALTIME_TIMESTAMP"]) / 1_000_000
    except (KeyError, TypeError, ValueError, OverflowError):
        return None
    fields = {}
    for key, value in KERNEL_FIELDS.findall(message[prefix.end():]):
        fields.setdefault(key, value)
    decision, title = PREFIXES[prefix[1]]
    return {
        "tipo": decision, "hora": when, "titulo": title, "origem": fields.get("SRC"),
        "destino": fields.get("DST"), "porta_origem": fields.get("SPT"),
        "porta_destino": fields.get("DPT"), "protocolo": fields.get("PROTO"),
        "regra": prefix[1], "entrada": fields.get("IN"), "saida": fields.get("OUT"),
    }


def suricata_event(row):
    alert = row.get("alert")
    if row.get("event_type") != "alert" or not isinstance(alert, dict):
        return None
    verdict = row.get("verdict")
    return {
        "tipo": "suricata", "hora": epoch(row.get("timestamp")),
        "titulo": alert.get("signature") or "Assinatura Suricata", "origem": row.get("src_ip"),
        "destino": row.get("dest_ip"), "porta_origem": row.get("src_port"),
        "porta_destino": row.get("dest_port"), "protocolo": row.get("proto"),
        "regra": ":".join(str(alert.get(key, "–")) for key in ("gid", "signature_id", "rev")),
        "severidade": alert.get("severity"), "categoria": alert.get("category"),
        "acao": alert.get("action"), "veredito": verdict.get("action") if isinstance(verdict, dict) else None,
        "fluxo": row.get("flow_id"),
    }


def ai_event(row):
    if not row.get("inicio_janela_utc") or not row.get("ip_origem"):
        return None
    score = row.get("pontuacao")
    return {
        "tipo": "ia", "hora": epoch(row["inicio_janela_utc"]), "titulo": "Desvio do perfil de tráfego",
        "origem": row["ip_origem"], "pontuacao": score if isinstance(score, (int, float)) else None,
        "janela": row.get("janela_segundos"), "lote": row.get("lote_zeek"),
        "metricas": row.get("metricas"), "medianas": row.get("medianas_base"),
    }


def site_domain(raw, kind):
    if not isinstance(raw, str) or len(raw) > 260:
        return None
    if kind == "http":
        name, separator, port = raw.rpartition(":")
        if separator and port.isascii() and port.isdecimal():
            raw = name
    try:
        domain = raw.strip().removesuffix(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    parts = domain.split(".")
    if (len(domain) > 253 or all(part.isdecimal() for part in parts)
            or not all(DOMAIN_LABEL.fullmatch(part) for part in parts)
            or domain.endswith((".in-addr.arpa", ".ip6.arpa"))):
        return None
    return domain


def eve_events(row):
    kind = row.get("event_type")
    if kind == "alert":
        return (suricata_event(row),)
    if kind not in ("dns", "tls", "http"):
        return ()
    details = row.get(kind)
    if not isinstance(details, dict):
        return ()
    if kind == "dns":
        if details.get("type") not in ("query", "request"):
            return ()
        queries = details.get("queries")
        hosts = ([query.get("rrname") for query in queries if isinstance(query, dict)]
                 if isinstance(queries, list) else [details.get("rrname")])
    else:
        hosts = [details.get("sni" if kind == "tls" else "hostname")]

    domains = dict.fromkeys(filter(None, (site_domain(host, kind) for host in hosts)))
    return tuple({
        "tipo": kind, "hora": epoch(row.get("timestamp")), "titulo": domain,
        "origem": row.get("src_ip"), "destino": row.get("dest_ip"), "porta_destino": row.get("dest_port"),
        "protocolo": row.get("proto"), "sensor": "Suricata",
    } for domain in domains)


def zeek_site_event(row, kind, field):
    domain = site_domain(row.get(field), kind)
    timestamp = row.get("ts")
    if not domain or type(timestamp) not in (int, float) or not 0 < timestamp < 253402300800:
        return None
    return {
        "tipo": kind, "hora": timestamp, "titulo": domain, "origem": row.get("id.orig_h"),
        "destino": row.get("id.resp_h"), "porta_destino": row.get("id.resp_p"), "sensor": "Zeek",
    }


def parse_lines(lines, parser, since, now):
    events = []
    invalid = 0
    for line in lines:
        if not line.strip():
            continue
        try:
            row = json.loads(line, parse_constant=reject_constant, parse_float=finite_float)
            if not isinstance(row, dict):
                raise ValueError("objeto esperado")
        except ValueError:
            invalid += 1
            continue
        parsed = parser(row)
        observations = parsed if isinstance(parsed, tuple) else (parsed,)
        events.extend(event for event in observations if event and since <= event["hora"] <= now)
    return events, invalid


def reject_constant(value):
    raise ValueError(f"constante JSON inválida: {value}")


def finite_float(value):
    result = float(value)
    if not isfinite(result):
        raise ValueError("número JSON fora do intervalo")
    return result


def file_events(paths, parser, since, now):
    events = []
    files_read = invalid = 0
    partial = False
    for path in dict.fromkeys(paths):
        try:
            with path.open("rb") as file:
                file.seek(0, 2)
                offset = max(0, file.tell() - MAX_LOG_BYTES)
                file.seek(offset)
                if offset:
                    file.readline()
                    partial = True
                data = file.read(MAX_LOG_BYTES).decode("utf-8", errors="replace")
        except FileNotFoundError:
            continue
        except OSError:
            partial = True
            continue
        lines = data.splitlines(keepends=True)
        if lines and not lines[-1].endswith("\n"):
            lines.pop()
        parsed, errors = parse_lines(lines, parser, since, now)
        events.extend(parsed)
        files_read += 1
        invalid += errors
    detail = "Arquivo local" if files_read == 1 else f"{files_read} arquivos locais"
    if not files_read:
        return events, {"estado": "pendente", "detalhe": "Arquivo ausente ou sem acesso"}
    if partial or invalid:
        return events, {"estado": "parcial", "detalhe": "Leitura parcial ou registros inválidos"}
    return events, {"estado": "ativo", "detalhe": detail}


def journal_events(since, now):
    if not which("journalctl"):
        return [], {"estado": "pendente", "detalhe": "Configure um arquivo do nftables"}
    try:
        completed = subprocess.run(
            ["journalctl", "-k", "--no-pager", "-o", "json", "--output-fields=MESSAGE",
             "--grep=FIA_(ALLOW_WEB|ALLOW_DNS|DROP_FORWARD)", f"--since=@{int(since)}",
             "--lines=25001"], capture_output=True, text=True, timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired):
        return [], {"estado": "pendente", "detalhe": "Journal indisponível"}
    lines = completed.stdout.splitlines()
    if not lines and (completed.stderr or completed.returncode not in (0, 1)):
        return [], {"estado": "pendente", "detalhe": "Verifique o acesso ao journal do kernel"}
    events, invalid = parse_lines(lines[:25000], traffic_event, since, now)
    if len(lines) > 25000 or invalid:
        return events, {"estado": "parcial", "detalhe": "Amostra recente do journal"}
    return events, {"estado": "ativo", "detalhe": "Journal do kernel"}


class PolicyHistory:
    def __init__(self, database, directory):
        self.database = database
        self.directory = directory
        database.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with closing(self.connect()) as connection, connection:
            connection.execute("""CREATE TABLE IF NOT EXISTS revisions (
                id INTEGER PRIMARY KEY, arquivo TEXT, hora REAL, hash TEXT,
                anterior TEXT, conteudo TEXT, diff TEXT
            )""")

    def connect(self):
        connection = sqlite3.connect(self.database, timeout=5)
        connection.row_factory = sqlite3.Row
        return connection

    def capture(self):
        found = 0
        with closing(self.connect()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            for name in POLICIES:
                try:
                    raw = (self.directory / name).read_bytes()
                except FileNotFoundError:
                    raw = None
                digest = sha256(raw).hexdigest() if raw is not None else None
                previous = connection.execute(
                    "SELECT hash, conteudo FROM revisions WHERE arquivo = ? ORDER BY id DESC LIMIT 1", (name,)
                ).fetchone()
                if (previous is None and raw is None) or (previous and previous["hash"] == digest):
                    continue
                content = raw.decode("utf-8") if raw is not None else None
                old = previous["conteudo"] if previous else None
                diff = "\n".join(unified_diff((old or "").splitlines(), (content or "").splitlines(),
                                               fromfile="Anterior", tofile=name, lineterm=""))
                connection.execute(
                    "INSERT INTO revisions (arquivo, hora, hash, anterior, conteudo, diff) VALUES (?, ?, ?, ?, ?, ?)",
                    (name, datetime.now(timezone.utc).timestamp(), digest, (previous["hash"] or "") if previous else None,
                     content, diff),
                )
                found += 1
        return found

    def list(self):
        with closing(self.connect()) as connection:
            rows = connection.execute(
                "SELECT id, arquivo, hora, hash, anterior, diff FROM revisions ORDER BY id DESC LIMIT 100"
            ).fetchall()
        return [dict(row) for row in rows]


def demo_events(now):
    rng = Random(118)
    events = []
    for slot in range(168 * 2):
        hour = (now - slot * 1800) / 3600 % 24
        volume = 8 + int(35 * max(0, 1 - abs(hour - 16) / 13)) + rng.randrange(16)
        for index in range(volume):
            blocked = index < max(1, volume // 9 + rng.randrange(-2, 3))
            dns = index % 4 == 0
            rule = "FIA_DROP_FORWARD" if blocked else "FIA_ALLOW_DNS" if dns else "FIA_ALLOW_WEB"
            decision, title = PREFIXES[rule]
            events.append({
                "tipo": decision, "hora": now - slot * 1800 - rng.randrange(20, 1800), "titulo": title,
                "origem": f"192.0.2.{12 + index % 19}", "destino": f"198.51.100.{2 + index % 11}",
                "porta_destino": 8443 if blocked else 53 if dns else 443,
                "protocolo": "UDP" if dns and not blocked else "TCP", "regra": rule,
            })
    signatures = ("Consulta DNS fora do padrão esperado", "Política de protocolo HTTP", "Evento de negociação TLS")
    for index in range(24):
        events.append({
            "tipo": "suricata", "hora": now - 85 - index * 3530, "titulo": signatures[index % 3],
            "origem": f"192.0.2.{23 + index % 9}", "destino": "198.51.100.8", "protocolo": "TCP",
            "regra": f"1:{9900100 + index % 3}:1", "severidade": 2 + index % 2, "acao": "allowed",
        })
    for index in range(11):
        events.append({
            "tipo": "ia", "hora": now - 240 - index * 7700, "titulo": "Desvio do perfil de tráfego",
            "origem": f"192.0.2.{18 + index % 7}", "pontuacao": -0.083 - index / 1000, "janela": 300,
            "metricas": {"conexoes": 146, "destinos_distintos": 18, "bytes_enviados": 54820110},
            "medianas": {"conexoes": 24, "destinos_distintos": 5, "bytes_enviados": 158000},
        })
    return events


def demo_history(now):
    rows = []
    for index, name in enumerate(("politica.nft", "suricata-ips.nft", "politica.nft")):
        digest = sha256(f"revisão simulada {index}".encode()).hexdigest()
        rows.append({"id": 3 - index, "arquivo": name, "hora": now - 4800 - index * 43900,
                     "hash": digest, "anterior": "revisão anterior" if index == 0 else None,
                     "diff": "--- Anterior\n+++ politica.nft\n@@ -1 +1 @@\n-# Política de laboratório\n+# Política de encaminhamento LAN/WAN"})
    return rows


def demo_sites(now):
    observations = (("tls", "example.com"), ("dns", "example.com"), ("http", "www.example.org"),
                    ("dns", "arquivos.example.net"), ("tls", "www.example.org"))
    return [{"tipo": kind, "hora": now - 55 - index * 160, "titulo": domain, "origem": "192.0.2.12",
             "destino": "198.51.100.9", "sensor": "Exemplo"}
            for index, (kind, domain) in enumerate(observations)]


def traffic_log_path(args):
    exported = ROOT / "dados-gateway/trafego.jsonl"
    if args.trafego is not None:
        return args.trafego
    return exported if exported.is_file() else None


def sources_version(args):
    if args.demo:
        return ()
    paths = [*args.eve, args.ia, args.banco, traffic_log_path(args) or ROOT / "dados-gateway/trafego.jsonl"]
    if args.zeek_sites_dir:
        paths.extend(args.zeek_sites_dir / name for name in ZEEK_SITE_LOGS)
    # O monitor da IA publica cada lote com um arquivo novo no diretório.
    version = []
    for path in paths:
        try:
            info = path.stat()
        except OSError:
            version.append((path, None))
        else:
            version.append((path, info.st_ino, info.st_size, info.st_mtime_ns))
    return tuple(version)


def dashboard(args, history, period):
    now = datetime.now(timezone.utc).timestamp()
    since = now - PERIODS[period]
    if args.demo:
        events = [event for event in demo_events(now) if event["hora"] >= since]
        sources = {name: {"estado": "demo", "detalhe": "Dados simulados"} for name in ("trafego", "suricata", "ia")}
        revisions = demo_history(now)
        sites = demo_sites(now)
        site_sources = [sources["suricata"]]
    else:
        traffic_path = traffic_log_path(args)
        traffic, traffic_status = (file_events([traffic_path], traffic_event, since, now)
                                   if traffic_path else journal_events(since, now))
        observations, suricata_status = file_events(args.eve, eve_events, since, now)
        alerts = [event for event in observations if event["tipo"] == "suricata"]
        sites = [event for event in observations if event["tipo"] != "suricata"]
        site_sources = [suricata_status]
        if args.zeek_sites_dir:
            for filename, (kind, field) in ZEEK_SITE_LOGS.items():
                records, status = file_events(
                    [args.zeek_sites_dir / filename],
                    lambda row: zeek_site_event(row, kind, field), since, now,
                )
                sites.extend(records)
                site_sources.append(status)
        ai_paths = sorted(args.ia.glob("*.jsonl")) if args.ia.is_dir() else [args.ia]
        if args.ia.is_dir() and not ai_paths:
            ai, ai_status = [], {"estado": "pendente", "detalhe": "Aguardando lotes da IA"}
        else:
            ai, ai_status = file_events(ai_paths, ai_event, since, now)
        events = traffic + alerts + ai
        sources = {"trafego": traffic_status, "suricata": suricata_status, "ia": ai_status}
        revisions = history.list()

    counts = Counter(event["tipo"] for event in events)
    width = PERIODS[period] / 18
    timeline = [{"hora": since + i * width, **dict.fromkeys(EVENT_GROUP, 0)} for i in range(18)]
    groups = {"trafego": [], "alertas": [], "sites": []}
    for event in sorted(events + sites, key=lambda event: event["hora"], reverse=True):
        kind = event["tipo"]
        group = EVENT_GROUP[kind]
        bucket = min(len(timeline) - 1, int((event["hora"] - since) / width))
        timeline[bucket][kind] += 1
        if len(groups[group]) < 300:
            groups[group].append(event)
    sites_available = any(source["estado"] != "pendente" for source in site_sources)
    site_status = "Dados simulados" if args.demo else "Sensores locais"
    if not sites_available:
        site_status = "Aguardando logs do Suricata ou Zeek"
    elif any(source["estado"] == "parcial" for source in site_sources):
        site_status = "Leitura parcial dos logs"
    return {"hora": now, "demo": args.demo, "totais": counts, "fontes": sources, "fonte_sites": site_status,
            "sites_disponiveis": sites_available,
            "serie": timeline, "eventos": groups, "politicas": revisions}
