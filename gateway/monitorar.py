import argparse
from dataclasses import dataclass
from ipaddress import ip_network
import json
import os
from pathlib import Path
import re
import sys
from tempfile import NamedTemporaryFile
from time import sleep

from firewall_ia import DEFAULT_CONTAMINATION, TIMESTAMP_LIMIT, aggregate, fit_detector, read_logs


BATCH_SECONDS = 300
BATCH_NAME = re.compile(r"conn\.([0-9]{1,12})\.([0-9]{1,12})\.log(?:\.gz)?")


@dataclass(frozen=True)
class Batch:
    opened: int
    closed: int
    path: Path

    @property
    def name(self):
        return f"conn.{self.opened}.{self.closed}"

    def windows(self, source_networks):
        return aggregate(
            read_logs((self.path,)), BATCH_SECONDS, source_networks, batch_start=self.opened
        )


def closed_batches(directory):
    batches = {}
    for path in sorted(directory.iterdir()):
        match = BATCH_NAME.fullmatch(path.name)
        if match is None or not path.is_file():
            continue
        opened, closed = map(int, match.groups())
        if not 0 <= opened < closed < TIMESTAMP_LIMIT or abs(closed - opened - BATCH_SECONDS) > 10:
            raise ValueError(f"{path}: esperado um lote fechado de cerca de cinco minutos")
        # Um arquivo compactado e seu original representam o mesmo lote.
        batches.setdefault((opened, closed), Batch(opened, closed, path))
    return [batches[key] for key in sorted(batches)]


def reference_windows(batches, source_networks):
    windows = {}
    for batch in batches:
        windows.update(batch.windows(source_networks))
    return windows


def publish_alerts(destination, alerts):
    with NamedTemporaryFile(
        dir=destination.parent, prefix=".alertas-", mode="w", encoding="utf-8", delete=False
    ) as output:
        temporary = Path(output.name)
        try:
            count = 0
            for alert in alerts:
                print(json.dumps(alert), file=output)
                count += 1
            output.flush()
            os.fsync(output.fileno())
            # A publicação de um lote termina em uma única operação sem sobrescrita.
            os.link(temporary, destination)
            return count
        except FileExistsError:
            return None
        finally:
            temporary.unlink(missing_ok=True)


def scan_batches(detector, directory, output, source_networks, cutoff):
    failed = False
    for batch in closed_batches(directory):
        if batch.opened < cutoff:
            continue
        destination = output / f"{batch.name}.alertas.jsonl"
        if destination.exists():
            continue
        try:
            observed = batch.windows(source_networks)
            alerts = detector.alerts(observed, batch.closed - batch.opened)
            count = publish_alerts(destination, ({**alert, "lote_zeek": batch.name} for alert in alerts))
        except (OSError, EOFError, ValueError) as error:
            print(f"Erro no lote {batch.path}: {error}", file=sys.stderr, flush=True)
            failed = True
            continue
        if count is not None:
            print(
                f"{batch.name}: {len(observed)} origens avaliadas, {count} alertas.",
                file=sys.stderr, flush=True,
            )
    return failed


def main():
    parser = argparse.ArgumentParser(description="Monitora lotes Zeek da interface LAN do gateway")
    parser.add_argument("--base-dir", type=Path, required=True, help="lotes históricos para treino")
    parser.add_argument("--calibracao-dir", type=Path, required=True, help="lotes posteriores para calibração")
    parser.add_argument("--lotes-dir", type=Path, required=True, help="diretório dos logs do sensor")
    parser.add_argument("--saida", type=Path, required=True, help="diretório de resultados JSONL")
    parser.add_argument(
        "--origem-cidr", type=ip_network, required=True, action="append", help="sub-rede LAN (pode ser repetida)"
    )
    parser.add_argument("--contaminacao", type=float, default=DEFAULT_CONTAMINATION)
    parser.add_argument("--intervalo", type=int, default=10, help="segundos entre verificações (padrão: 10)")
    parser.add_argument("--uma-vez", action="store_true", help="processa os lotes disponíveis e encerra")
    args = parser.parse_args()

    try:
        if args.intervalo <= 0:
            raise ValueError("--intervalo deve ser maior que zero")
        if not 0 < args.contaminacao <= 0.5:
            raise ValueError("--contaminacao deve ser maior que 0 e no máximo 0.5")
        baseline_batches = closed_batches(args.base_dir)
        calibration_batches = closed_batches(args.calibracao_dir)
        if not baseline_batches or not calibration_batches:
            raise ValueError("os diretórios de treino e calibração precisam ter lotes fechados do gateway")
        reference = baseline_batches + calibration_batches
        if any(first.closed > second.opened for first, second in zip(reference, reference[1:])):
            raise ValueError("os lotes de treino e calibração precisam estar em ordem e sem sobreposição")
        baseline = reference_windows(baseline_batches, args.origem_cidr)
        calibration = reference_windows(calibration_batches, args.origem_cidr)
        detector = fit_detector(baseline, args.contaminacao, calibration)
        args.saida.mkdir(mode=0o700, parents=True, exist_ok=True)
        print(
            f"Modelo treinado com {len(baseline)} janelas. Monitorando {args.lotes_dir}.",
            file=sys.stderr, flush=True,
        )
        while True:
            failed = scan_batches(
                detector, args.lotes_dir, args.saida, args.origem_cidr, calibration_batches[-1].closed
            )
            if args.uma_vez:
                return int(failed)
            sleep(args.intervalo)
    except KeyboardInterrupt:
        return 0
    except (OSError, EOFError, ValueError) as error:
        parser.exit(2, f"Erro: {error}\n")


if __name__ == "__main__":
    sys.exit(main())
