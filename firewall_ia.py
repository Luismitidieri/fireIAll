import argparse
from bisect import bisect_left
from dataclasses import dataclass, field
from datetime import datetime, timezone
import gzip
from ipaddress import ip_address, ip_network
import json
from pathlib import Path
from random import Random
from statistics import median
import sys

from sklearn.ensemble import IsolationForest


DEFAULT_WINDOW_SECONDS = 60
DEFAULT_CONTAMINATION = 0.02
TIMESTAMP_LIMIT = 253402300800
METRIC_NAMES = (
    "conexoes",
    "destinos_distintos",
    "portas_destino_distintas",
    "bytes_enviados",
    "bytes_recebidos",
    "tentativas_tcp_sem_resposta_ou_rejeitadas",
)


@dataclass
class Window:
    connections: int = 0
    destinations: set = field(default_factory=set)
    ports: set = field(default_factory=set)
    sent_bytes: int = 0
    received_bytes: int = 0
    unsuccessful_tcp: int = 0

    def features(self):
        return (
            self.connections,
            len(self.destinations),
            len(self.ports),
            self.sent_bytes,
            self.received_bytes,
            self.unsuccessful_tcp,
        )


def read_logs(paths):
    for path in paths:
        open_log = gzip.open if path.suffix == ".gz" else open
        with open_log(path, "rt", encoding="utf-8") as lines:
            for line_number, line in enumerate(lines, 1):
                if line.isspace():
                    continue
                location = f"{path}:{line_number}"
                try:
                    record = json.loads(line)
                except ValueError as error:
                    raise ValueError(f"{location}: esperado um objeto JSON por linha") from error
                yield location, record


def payload_bytes(record, name):
    value = record.get(name)
    if value is None:
        return 0
    if type(value) is not int or not 0 <= value < 2**64:
        raise ValueError(f"{name} deve ser uma contagem inteira de bytes")
    return value


def host_address(record, name):
    address = record[name]
    if not isinstance(address, str):
        raise ValueError(f"{name} deve ser um endereço IP em texto")
    return ip_address(address)


def aggregate(records, window_seconds, source_networks=(), *, batch_start=None):
    windows = {}
    for location, record in records:
        try:
            if not isinstance(record, dict) or not isinstance(record.get("proto"), str):
                raise ValueError("esperado um objeto de conn.log com o campo proto")
            protocol = record["proto"]
            if protocol not in ("tcp", "udp"):
                continue

            source = host_address(record, "id.orig_h")
            if source_networks and not any(source in network for network in source_networks):
                continue

            timestamp = record["ts"]
            if type(timestamp) not in (int, float) or not 0 <= timestamp < TIMESTAMP_LIMIT:
                raise ValueError("ts deve ser um timestamp Unix em segundos")
            destination = host_address(record, "id.resp_h")
            port = record["id.resp_p"]
            if type(port) is not int or not 0 <= port <= 65535:
                raise ValueError("id.resp_p deve ser uma porta inteira entre 0 e 65535")
            sent_bytes = payload_bytes(record, "orig_bytes")
            received_bytes = payload_bytes(record, "resp_bytes")
        except (KeyError, ValueError) as error:
            raise ValueError(f"{location}: {error}") from error

        start = int(timestamp) // window_seconds * window_seconds if batch_start is None else batch_start
        key = (start, str(source))
        if key not in windows:
            windows[key] = Window()
        window = windows[key]
        window.connections += 1
        window.destinations.add(destination)
        window.ports.add(port)
        window.sent_bytes += sent_bytes
        window.received_bytes += received_bytes
        if protocol == "tcp" and record.get("conn_state") in ("S0", "REJ"):
            window.unsuccessful_tcp += 1
    return windows


def split_capture(windows):
    starts = sorted({start for start, _ in windows})
    if len(starts) < 3:
        raise ValueError("a captura precisa de pelo menos três intervalos com tráfego TCP ou UDP; colete por mais tempo")

    calibration_start = starts[3 * len(starts) // 5]
    observed_start = starts[4 * len(starts) // 5]
    baseline, calibration, observed = {}, {}, {}
    for key, metrics in windows.items():
        start, _ = key
        if start < calibration_start:
            baseline[key] = metrics
        elif start < observed_start:
            calibration[key] = metrics
        else:
            observed[key] = metrics
    return baseline, calibration, observed


@dataclass
class Detector:
    model: IsolationForest
    threshold: float
    baseline_medians: dict

    def alerts(self, observed, window_seconds):
        if not observed:
            return
        observed_keys = sorted(observed)
        observed_rows = [observed[key].features() for key in observed_keys]
        scores = self.model.score_samples(observed_rows) - self.threshold
        for (start, source), metrics, score in zip(observed_keys, observed_rows, scores):
            if score >= 0:
                continue
            start_utc = datetime.fromtimestamp(start, tz=timezone.utc)
            yield {
                "inicio_janela_utc": start_utc.isoformat().replace("+00:00", "Z"),
                "janela_segundos": window_seconds,
                "ip_origem": source,
                "pontuacao": float(score),
                "metricas": dict(zip(METRIC_NAMES, metrics)),
                "medianas_base": self.baseline_medians,
            }


def fit_detector(baseline, contamination, calibration=None):
    baseline_rows = [baseline[key].features() for key in sorted(baseline)]
    if not baseline_rows:
        raise ValueError("a base não contém registros TCP ou UDP para as origens selecionadas")
    if all(row == baseline_rows[0] for row in baseline_rows):
        raise ValueError("a base precisa de janelas com pelo menos dois padrões distintos")
    if calibration is not None:
        if not calibration:
            raise ValueError("a calibração não contém registros TCP ou UDP para as origens selecionadas")
        if max(baseline)[0] >= min(calibration)[0]:
            raise ValueError("base, calibração e entrada precisam cobrir períodos em ordem, sem janelas sobrepostas")

    model = IsolationForest(
        contamination=contamination if calibration is None else "auto", random_state=42
    )
    model.fit(baseline_rows)
    threshold = model.offset_
    if calibration is not None:
        calibration_rows = [calibration[key].features() for key in sorted(calibration)]
        calibration_scores = sorted(model.score_samples(calibration_rows))
        # Estritamente abaixo do limiar para respeitar a taxa mesmo com pontuações empatadas.
        threshold = calibration_scores[int(len(calibration_scores) * contamination)]
        calibration_alerts = bisect_left(calibration_scores, threshold)
        print(
            f"Calibração: {calibration_alerts}/{len(calibration_scores)} janelas sinalizadas "
            f"({calibration_alerts / len(calibration_scores):.2%}). "
            f"Meta: até {contamination:.2%}. Limiar: {threshold:.6f}.",
            file=sys.stderr,
        )

    baseline_medians = {
        name: median(column) for name, column in zip(METRIC_NAMES, zip(*baseline_rows))
    }
    return Detector(model, threshold, baseline_medians)


def report_anomalies(baseline, observed, window_seconds, contamination, calibration=None):
    if not observed:
        raise ValueError("a entrada não contém registros TCP ou UDP para as origens selecionadas")
    if calibration and max(calibration)[0] >= min(observed)[0]:
        raise ValueError("base, calibração e entrada precisam cobrir períodos em ordem, sem janelas sobrepostas")

    detector = fit_detector(baseline, contamination, calibration)
    alert_count = 0
    for alert in detector.alerts(observed, window_seconds):
        print(json.dumps(alert))
        alert_count += 1

    print(
        f"Base: {len(baseline)} janelas. "
        f"Entrada: {len(observed)} janelas. Alertas: {alert_count} "
        f"({alert_count / len(observed):.2%}).",
        file=sys.stderr,
    )


def demo_records(rng, start, minutes, backup=False):
    for minute in range(minutes):
        for source in ("192.0.2.10", "192.0.2.11"):
            for _ in range(rng.randint(8, 25)):
                port = rng.choice((53, 443, 443, 8443))
                protocol = "udp" if port == 53 else "tcp"
                unsuccessful = protocol == "tcp" and rng.random() < 0.04
                yield "demonstração", {
                    "ts": start + minute * DEFAULT_WINDOW_SECONDS + rng.random() * 59,
                    "id.orig_h": source,
                    "id.resp_h": f"198.51.100.{rng.randint(1, 8)}",
                    "id.resp_p": port,
                    "proto": protocol,
                    "conn_state": "S0" if unsuccessful else "SF",
                    "orig_bytes": 0 if unsuccessful else rng.randint(100, 1800),
                    "resp_bytes": 0 if unsuccessful else rng.randint(300, 12000),
                }

        if backup and minute == minutes - 1:
            for index in range(25):
                yield "demonstração", {
                    "ts": start + minute * DEFAULT_WINDOW_SECONDS + index,
                    "id.orig_h": "192.0.2.10",
                    "id.resp_h": "198.51.100.20",
                    "id.resp_p": 443,
                    "proto": "tcp",
                    "conn_state": "SF",
                    "orig_bytes": 2_000_000,
                    "resp_bytes": 3000,
                }


def run_demo(calibrated):
    rng = Random(42)
    start = 1_735_689_600
    baseline_minutes = 240
    baseline = aggregate(demo_records(rng, start, baseline_minutes), DEFAULT_WINDOW_SECONDS)
    observed_start = start + baseline_minutes * DEFAULT_WINDOW_SECONDS
    observed_minutes = 12
    calibration = None
    if calibrated:
        calibration_minutes = 240
        calibration = aggregate(
            demo_records(rng, observed_start, calibration_minutes), DEFAULT_WINDOW_SECONDS
        )
        observed_start += calibration_minutes * DEFAULT_WINDOW_SECONDS
        observed_minutes = 240
    observed = aggregate(
        demo_records(rng, observed_start, observed_minutes, backup=True), DEFAULT_WINDOW_SECONDS
    )
    report_anomalies(
        baseline, observed, DEFAULT_WINDOW_SECONDS, DEFAULT_CONTAMINATION, calibration
    )


def add_log_options(command):
    command.add_argument("--entrada", type=Path, nargs="+", required=True, help="logs para análise")
    command.add_argument(
        "--origem-cidr", type=ip_network, action="append", default=[],
        help="sub-rede de origem a incluir (pode ser repetida)",
    )
    command.add_argument(
        "--janela", type=int, default=DEFAULT_WINDOW_SECONDS,
        help=f"duração em segundos (padrão: {DEFAULT_WINDOW_SECONDS})",
    )
    command.add_argument(
        "--contaminacao", type=float, default=DEFAULT_CONTAMINATION,
        help=f"fração de referência para ajustar o limiar (padrão: {DEFAULT_CONTAMINATION})",
    )


def main():
    parser = argparse.ArgumentParser(description="Detector de anomalias em logs conn.log do Zeek")
    commands = parser.add_subparsers(dest="command", required=True)
    demo = commands.add_parser("demo", help="executa uma simulação com registros sintéticos")
    demo.add_argument(
        "--calibrada", action="store_true", help="usa períodos separados de calibração e avaliação"
    )
    detect = commands.add_parser("detectar", help="analisa logs JSON do Zeek")
    detect.add_argument("--base", type=Path, nargs="+", required=True, help="logs históricos")
    detect.add_argument(
        "--calibracao", type=Path, nargs="+", help="logs de um período habitual posterior à base"
    )
    add_log_options(detect)
    capture = commands.add_parser(
        "analisar-captura", help="divide logs de uma coleta em treino, calibração e avaliação"
    )
    add_log_options(capture)
    args = parser.parse_args()

    try:
        if args.command == "demo":
            run_demo(args.calibrada)
            return

        if args.janela <= 0:
            raise ValueError("--janela deve ser maior que zero")
        if not 0 < args.contaminacao <= 0.5:
            raise ValueError("--contaminacao deve ser maior que 0 e no máximo 0.5")
        if args.command == "analisar-captura":
            windows = aggregate(read_logs(args.entrada), args.janela, args.origem_cidr)
            baseline, calibration, observed = split_capture(windows)
        else:
            baseline = aggregate(read_logs(args.base), args.janela, args.origem_cidr)
            calibration = None
            if args.calibracao is not None:
                calibration = aggregate(read_logs(args.calibracao), args.janela, args.origem_cidr)
            observed = aggregate(read_logs(args.entrada), args.janela, args.origem_cidr)
        report_anomalies(baseline, observed, args.janela, args.contaminacao, calibration)
    except (OSError, EOFError, ValueError) as error:
        parser.exit(2, f"Erro: {error}\n")


if __name__ == "__main__":
    main()
