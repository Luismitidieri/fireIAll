import argparse
import gzip
import json
import os
from pathlib import Path
import re
import sys
from tempfile import NamedTemporaryFile


BLOCKING_ACTIONS = {"drop", "reject", "rejectsrc", "rejectdst", "rejectboth"}
RULE_ACTIONS = BLOCKING_ACTIONS | {"alert", "pass"}
RULE = re.compile(r"([ \t]*)([a-z]+)[ \t]+[^\r\n(]+\((.*)\)[ \t]*(?:#.*)?")
QUOTED = re.compile(r'"(?:[^"\\]|\\.)*"')
RULE_IDS = re.compile(r"(?:^|;)[ \t]*(gid|sid|rev)[ \t]*:[ \t]*([0-9]+)[ \t]*(?=;)")


def parse_identity(value):
    if re.fullmatch(r"[0-9]+:[0-9]+:[0-9]+", value) is None:
        raise argparse.ArgumentTypeError("use GID:SID:REV, como aparece na revisão do EVE")
    return tuple(map(int, value.split(":")))


def read_eve(paths):
    for path in paths:
        open_log = gzip.open if path.suffix == ".gz" else open
        with open_log(path, "rt", encoding="utf-8") as file:
            for number, line in enumerate(file, 1):
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError as error:
                    if not line.endswith("\n"):
                        print(f"{path}:{number}: última linha parcial ignorada", file=sys.stderr)
                        continue
                    raise ValueError(f"{path}:{number}: JSON inválido no EVE") from error
                if not isinstance(record, dict):
                    raise ValueError(f"{path}:{number}: esperado um objeto JSON no EVE")
                if record.get("event_type") != "alert":
                    continue
                alert = record.get("alert")
                fields = ("gid", "signature_id", "rev")
                if not isinstance(alert, dict) or any(type(alert.get(key)) is not int for key in fields):
                    raise ValueError(f"{path}:{number}: alerta EVE sem GID, SID ou revisão válidos")
                yield tuple(alert[key] for key in fields), record, alert


def review_alerts(paths):
    summaries = {}
    allowed_signatures = set()
    for identity, record, alert in read_eve(paths):
        if identity not in summaries:
            summaries[identity] = {
                "regra": ":".join(map(str, identity)),
                "assinatura": alert.get("signature"),
                "categoria": alert.get("category"),
                "severidade": alert.get("severity"),
                "eventos": 0,
                "bloqueios_da_regra": 0,
            }
        summary = summaries[identity]
        summary["eventos"] += 1
        action = alert.get("action")
        if action == "allowed":
            allowed_signatures.add(identity)
        if action == "blocked":
            summary["bloqueios_da_regra"] += 1
        summary["amostra"] = {
            key: record[key]
            for key in ("timestamp", "flow_id", "src_ip", "src_port", "dest_ip", "dest_port", "proto", "verdict")
            if key in record
        }
    return summaries, allowed_signatures


def prepare_rules(rules, approved):
    lines = []
    matched = set()
    approved_by_sid = {identity[:2]: identity for identity in approved}
    if len(approved_by_sid) != len(approved):
        raise ValueError("selecione apenas uma revisão por GID e SID")

    active_rules = 0
    with rules.open(encoding="utf-8") as file:
        for number, line in enumerate(file, 1):
            if not line.strip() or line.lstrip().startswith("#"):
                lines.append(line)
                continue

            match = RULE.fullmatch(line.rstrip("\n"))
            if match is None or match[2] not in RULE_ACTIONS:
                raise ValueError(f"{rules}:{number}: esperado o formato de uma regra por linha do suricata-update")
            action = match[2]
            identifiers = RULE_IDS.findall(QUOTED.sub('""', match[3]))
            fields = dict(identifiers)
            if "sid" not in fields or len(fields) != len(identifiers):
                raise ValueError(f"{rules}:{number}: identificadores da regra inválidos")
            identity = (int(fields.get("gid", 1)), int(fields["sid"]), int(fields.get("rev", 0)))

            replacement = "alert" if action in BLOCKING_ACTIONS else action
            if identity[:2] in approved_by_sid:
                if approved_by_sid[identity[:2]] != identity or identity in matched:
                    raise ValueError(f"{rules}:{number}: revisão diferente ou regra duplicada para {identity[:2]}")
                if action == "pass":
                    raise ValueError(f"{rules}:{number}: selecione uma assinatura de alerta")
                replacement = "drop"
                matched.add(identity)

            lines.append(f"{line[:match.start(2)]}{replacement}{line[match.end(2):]}")
            active_rules += 1

    missing = approved - matched
    if missing:
        raise ValueError(f"assinaturas aprovadas ausentes nas regras ativas: {sorted(missing)}")
    if not active_rules:
        raise ValueError(f"{rules}: nenhuma assinatura ativa")
    return lines, active_rules


def write_rules(destination, lines):
    with NamedTemporaryFile(
        dir=destination.parent, prefix=".suricata-", mode="w", encoding="utf-8", delete=False
    ) as output:
        temporary = Path(output.name)
        try:
            output.writelines(lines)
            output.flush()
            os.fsync(output.fileno())
            output.close()
            os.link(temporary, destination)
        except FileExistsError as error:
            raise ValueError(f"{destination}: escolha o caminho de um novo arquivo de regras") from error
        finally:
            temporary.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description="Revisa alertas EVE e prepara regras do Suricata para o gateway")
    commands = parser.add_subparsers(dest="command", required=True)
    review = commands.add_parser("revisar", help="resume os alertas por GID, SID e revisão em JSONL")
    review.add_argument("--eve", type=Path, nargs="+", required=True)
    review.add_argument("--regra", type=parse_identity, help="mostra os eventos de um GID:SID:REV")
    ids = commands.add_parser("preparar-ids", help="gera regras para monitoramento passivo")
    ips = commands.add_parser("preparar-ips", help="gera regras com bloqueio somente para assinaturas selecionadas")
    for command in (ids, ips):
        command.add_argument("--regras", type=Path, required=True, help="arquivo mesclado do suricata-update")
        command.add_argument("--saida", type=Path, required=True, help="caminho de um novo arquivo .rules")
    ips.add_argument("--eve", type=Path, nargs="+", required=True, help="logs da etapa em modo alerta")
    ips.add_argument("--aprovar", type=parse_identity, action="append", required=True, help="GID:SID:REV (repetível)")
    args = parser.parse_args()

    try:
        if args.command == "revisar":
            if args.regra is not None:
                for identity, record, _ in read_eve(args.eve):
                    if identity == args.regra:
                        print(json.dumps(record, ensure_ascii=False))
                return
            summaries, _ = review_alerts(args.eve)
            for record in sorted(summaries.values(), key=lambda row: (-row["eventos"], row["regra"])):
                print(json.dumps(record, ensure_ascii=False))
            print(f"{len(summaries)} assinaturas no EVE.", file=sys.stderr)
            return

        approved = set()
        if args.command == "preparar-ips":
            approved = set(args.aprovar)
            _, allowed_signatures = review_alerts(args.eve)
            missing = approved - allowed_signatures
            if missing:
                raise ValueError(f"assinaturas sem evento de alerta na revisão EVE: {sorted(missing)}")
        lines, active_rules = prepare_rules(args.regras, approved)
        write_rules(args.saida, lines)
        print(f"{args.saida}: {active_rules} regras ativas, {len(approved)} com ação drop.", file=sys.stderr)
    except (OSError, EOFError, ValueError) as error:
        parser.exit(2, f"Erro: {error}\n")


if __name__ == "__main__":
    main()
