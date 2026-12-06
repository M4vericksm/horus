import ipaddress
import os
import socket
from urllib.parse import urlparse

# Redes que nunca são alvo externo legítimo.
ALWAYS_BLOCKED = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("169.254.0.0/16"),  # APIPA / AWS metadata (169.254.169.254)
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("0.0.0.0/8"),
]

# Redes internas/VPN. Bloqueadas apenas quando ALLOW_PRIVATE_TARGETS estiver off.
PRIVATE_NETS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),  # CGNAT / Tailscale
    ipaddress.ip_network("fc00::/7"),       # ULA IPv6 (VPN/interno)
]


def validate_external_url(url: str, allow_unresolved: bool = False) -> None:
    """Recusa URLs que apontam para loopback, link-local/metadados e (com
    ALLOW_PRIVATE_TARGETS desligado) redes internas.

    ``allow_unresolved`` aceita host que nao resolve agora (ex.: nome interno
    cadastrado antes de o DNS existir): sem IP nao ha alvo a bloquear, e a
    conexao falharia de qualquer jeito. O que resolve continua checado.
    """
    allow_private_targets = os.getenv("ALLOW_PRIVATE_TARGETS", "true").lower() in ("1", "true", "yes", "on")
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Esquema inválido; use http ou https.")
    host = parsed.hostname
    if not host:
        raise ValueError("Host ausente.")

    try:
        addresses = [ipaddress.ip_address(host)]
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            if allow_unresolved:
                return
            raise ValueError("Host inválido ou não resolvível.") from exc
        addresses = []
        for info in infos:
            addr = info[4][0]
            try:
                addresses.append(ipaddress.ip_address(addr))
            except ValueError:
                continue
        if not addresses:
            raise ValueError("Host inválido ou não resolvível.")

    # ::ffff:127.0.0.1 e ::ffff:169.254.169.254 chegam ao alvo IPv4, mas um
    # IPv6Address nunca "está" numa rede IPv4: sem desembrulhar, passavam.
    addresses = [ip.ipv4_mapped if getattr(ip, "ipv4_mapped", None) else ip for ip in addresses]
    for ip in addresses:
        for net in ALWAYS_BLOCKED:
            if ip in net:
                raise ValueError(f"IP destino bloqueado por segurança: {ip}")
        if not allow_private_targets:
            for net in PRIVATE_NETS:
                if ip in net:
                    raise ValueError(f"IP destino bloqueado por segurança: {ip}")
