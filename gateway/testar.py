from contextlib import ExitStack
import json
import os
from pathlib import Path
import select
from shutil import which
import subprocess
import sys
from uuid import uuid4


POLICY = Path(__file__).with_name("politica.nft").resolve()
LAN_CLIENT = "192.0.2.2"
LAN_GATEWAY = "192.0.2.1"
WAN_GATEWAY = "198.51.100.1"
WAN_SERVER = "198.51.100.2"
OTHER_RESOLVER = "198.51.100.3"


SERVER = """
import select
import socket
import sys

listeners = []
for host in sys.argv[1:]:
    for port, kind in ((443, socket.SOCK_STREAM), (8443, socket.SOCK_STREAM),
                       (53, socket.SOCK_STREAM), (53, socket.SOCK_DGRAM)):
        listener = socket.socket(socket.AF_INET, kind)
        listener.bind((host, port))
        if kind == socket.SOCK_STREAM:
            listener.listen()
        listeners.append(listener)

print("pronto", flush=True)
while True:
    for listener in select.select(listeners, [], [])[0]:
        if listener.type == socket.SOCK_STREAM:
            connection, peer = listener.accept()
            with connection:
                connection.sendall(peer[0].encode("ascii"))
        else:
            _, peer = listener.recvfrom(128)
            listener.sendto(peer[0].encode("ascii"), peer)
"""


CLIENT = """
import socket
import sys

host, port, protocol, expected = sys.argv[1:]
kind = socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM
with socket.socket(socket.AF_INET, kind) as client:
    client.settimeout(2)
    try:
        client.connect((host, int(port)))
        if protocol == "tcp" and expected == "bloqueado":
            raise SystemExit(f"tcp {host}:{port}: a conexão deveria ter sido bloqueada")
        if protocol == "udp":
            client.send(b"teste")
        peer = client.recv(128).decode("ascii")
    except socket.timeout:
        if expected != "bloqueado":
            raise
    else:
        if peer != expected:
            raise SystemExit(f"{protocol} {host}:{port}: esperado {expected}, recebido {peer!r}")
"""


def command(*args, **kwargs):
    return subprocess.run(args, check=True, text=True, timeout=15, **kwargs)


def in_network(namespace, *args, **kwargs):
    return command("ip", "netns", "exec", namespace, *args, **kwargs)


def start_server(resources, namespace, *addresses):
    server = subprocess.Popen(
        ["ip", "netns", "exec", namespace, sys.executable, "-c", SERVER, *addresses],
        text=True, stdout=subprocess.PIPE,
    )

    def stop_server():
        server.kill()
        server.wait()
        server.stdout.close()

    resources.callback(stop_server)
    ready, _, _ = select.select([server.stdout], [], [], 5)
    if not ready or server.stdout.readline().strip() != "pronto":
        raise RuntimeError(f"o servidor de teste em {namespace} não iniciou")


def probe(source, target, port, protocol, expected):
    in_network(source, sys.executable, "-c", CLIENT, target, str(port), protocol, expected)


def test_gateway():
    prefix = f"fia-{uuid4().hex[:10]}"
    lan, gateway, wan = (f"{prefix}-{zone}" for zone in ("lan", "gw", "wan"))
    with ExitStack() as resources:
        for namespace in (lan, gateway, wan):
            command("ip", "netns", "add", namespace)
            resources.callback(command, "ip", "netns", "delete", namespace)
            command("ip", "-n", namespace, "link", "set", "lo", "up")

        for gateway_link, endpoint, endpoint_link in (
            ("fia-lan", lan, "cliente"), ("fia-wan", wan, "servidor")
        ):
            command(
                "ip", "link", "add", gateway_link, "netns", gateway,
                "type", "veth", "peer", "name", endpoint_link, "netns", endpoint,
            )

        for namespace, link, address in (
            (lan, "cliente", LAN_CLIENT),
            (gateway, "fia-lan", LAN_GATEWAY),
            (gateway, "fia-wan", WAN_GATEWAY),
            (wan, "servidor", WAN_SERVER),
            (wan, "servidor", OTHER_RESOLVER),
        ):
            command("ip", "-n", namespace, "addr", "add", f"{address}/24", "dev", link)
            command("ip", "-n", namespace, "link", "set", link, "up")

        command("ip", "-n", lan, "route", "add", "default", "via", LAN_GATEWAY)
        command("ip", "-n", wan, "route", "add", "192.0.2.0/24", "via", WAN_GATEWAY)
        in_network(gateway, "sysctl", "-w", "net.ipv4.ip_forward=1")
        start_server(resources, lan, LAN_CLIENT)
        start_server(resources, wan, WAN_SERVER, OTHER_RESOLVER)

        # Confirma que os destinos respondem antes de testar o bloqueio.
        probe(lan, WAN_SERVER, 8443, "tcp", LAN_CLIENT)
        probe(wan, LAN_CLIENT, 443, "tcp", WAN_SERVER)
        probe(lan, OTHER_RESOLVER, 53, "udp", LAN_CLIENT)

        in_network(gateway, "nft", "add", "table", "inet", "fia_tabela_auxiliar")
        in_network(gateway, "nft", "-c", "-f", str(POLICY))
        for _ in range(2):
            in_network(gateway, "nft", "-f", str(POLICY))
        in_network(gateway, "nft", "list", "table", "inet", "fia_tabela_auxiliar")

        probe(lan, WAN_SERVER, 443, "tcp", WAN_GATEWAY)
        probe(lan, WAN_SERVER, 53, "tcp", WAN_GATEWAY)
        probe(lan, WAN_SERVER, 53, "udp", WAN_GATEWAY)
        probe(lan, WAN_SERVER, 8443, "tcp", "bloqueado")
        probe(wan, LAN_CLIENT, 443, "tcp", "bloqueado")
        probe(lan, OTHER_RESOLVER, 53, "udp", "bloqueado")

        result = in_network(
            gateway, "nft", "-j", "list", "table", "inet", "firewall_ia", capture_output=True
        )
        ruleset = json.loads(result.stdout)["nftables"]
        counters = {
            item["counter"]["name"]: item["counter"]["packets"]
            for item in ruleset if "counter" in item
        }
        for name, minimum in (
            ("web_aceito", 1), ("dns_aceito", 2), ("fluxo_aceito", 1),
            ("encaminhamento_bloqueado", 3), ("nat_lan", 3),
        ):
            if counters.get(name, 0) < minimum:
                raise RuntimeError(f"contador {name}: esperado ao menos {minimum}, obtido {counters.get(name)}")

        prefixes = sorted(
            statement["log"]["prefix"].strip()
            for item in ruleset if "rule" in item
            for statement in item["rule"]["expr"] if "log" in statement
        )
        if prefixes != ["FIA_ALLOW_DNS", "FIA_ALLOW_WEB", "FIA_DROP_FORWARD"]:
            raise RuntimeError(f"regras de log encontradas após reaplicar: {prefixes}")

    print("Teste concluído. Web, DNS, NAT, bloqueios, contadores e regras de log verificados.")


def main():
    if sys.platform != "linux" or os.geteuid() != 0:
        sys.exit("Execute em uma VM Linux com sudo: sudo python3 gateway/testar.py")
    for binary in ("ip", "nft", "sysctl"):
        if which(binary) is None:
            sys.exit(f"Comando necessário: {binary}")
    try:
        test_gateway()
    except subprocess.CalledProcessError as error:
        sys.exit(f"Falha em {error.cmd[0]} (código {error.returncode}).")
    except (RuntimeError, subprocess.TimeoutExpired) as error:
        sys.exit(f"Falha no teste. {error}")


if __name__ == "__main__":
    main()
