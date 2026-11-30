"""Gera uma política DNS local para o dnsmasq."""

import argparse
import ipaddress
import re


ROTULO_DNS = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
RESOLVEDORES_MALWARE = ("1.1.1.2", "1.0.0.2")


def dominio(valor):
    nome = valor.strip().removesuffix(".").lower()
    rotulos = nome.split(".")
    if (not valor.isascii() or len(nome) > 253 or len(rotulos) < 2
            or rotulos[-1].isdecimal()
            or not all(ROTULO_DNS.fullmatch(rotulo) for rotulo in rotulos)):
        raise argparse.ArgumentTypeError("use um domínio como exemplo.com, sem URL ou curinga")
    return nome


def resolvedor(valor):
    try:
        if "%" in valor:
            raise ValueError
        endereco = ipaddress.ip_address(valor)
    except ValueError as erro:
        raise argparse.ArgumentTypeError("informe um endereço IPv4 ou IPv6 do resolvedor") from erro
    return str(endereco)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bloquear", action="append", type=dominio, default=[],
                        help="domínio e subdomínios a bloquear (repita para cada domínio)")
    origem = parser.add_mutually_exclusive_group(required=True)
    origem.add_argument("--filtrar-malware", action="store_true",
                        help="usar o DNS da Cloudflare com filtro de malware e phishing")
    origem.add_argument("--resolvedor", action="append", type=resolvedor,
                        help="IP de um resolvedor DNS (repita para adicionar outro)")
    parser.add_argument("--porta", type=int, default=5354,
                        help="porta em 127.0.0.1 (padrão: 5354 para teste)")
    args = parser.parse_args()
    if not 1 <= args.porta <= 65535:
        parser.error("--porta deve estar entre 1 e 65535")

    servidores = RESOLVEDORES_MALWARE if args.filtrar_malware else args.resolvedor
    linhas = [
        "listen-address=127.0.0.1",
        "bind-interfaces",
        f"port={args.porta}",
        "no-resolv",
        "no-hosts",
    ]
    linhas.extend(f"server={ip}" for ip in dict.fromkeys(servidores))
    linhas.extend(f"local=/{nome}/" for nome in dict.fromkeys(args.bloquear))
    print("\n".join(linhas))


if __name__ == "__main__":
    main()
