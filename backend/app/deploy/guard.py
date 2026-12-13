"""Address guard for outbound deploy calls (plan section 4: no server-side request forgery).

The user types the SIEM address, so the backend must not become a way to reach things it should not:
- https only, no user name or password in the address, no path, query or fragment;
- every address the name resolves to is checked, and the connection is pinned to the checked address
  (so a name that changes its answer between the check and the call cannot slip through);
- ALWAYS blocked: loopback, link-local (includes the cloud metadata address 169.254.169.254), unspecified,
  multicast, reserved;
- private ranges (10.x, 172.16.x, 192.168.x, fc00::/7 ...) are blocked unless the operator sets
  WAZUH_ALLOW_PRIVATE_TARGETS=true, which a lab does and a public host must not.
"""
import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit


class UnsafeTarget(Exception):
    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


@dataclass
class Target:
    host: str  # name or IP as typed (used for the TLS name check)
    port: int
    ip: str  # the checked address the connection is pinned to
    host_is_ip: bool

    @property
    def pinned_base(self) -> str:
        ip = f"[{self.ip}]" if ":" in self.ip else self.ip
        return f"https://{ip}:{self.port}"


def _classify(ip: ipaddress._BaseAddress) -> str:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast or ip.is_reserved:
        return "blocked"
    if not ip.is_global:
        return "private"
    return "public"


def check_target(url: str, *, allow_private: bool, resolver=socket.getaddrinfo, product: str = "Wazuh", example: str = "https://host:55000") -> Target:
    url = (url or "").strip()
    try:
        parts = urlsplit(url)
        port = parts.port
        host = parts.hostname
    except ValueError:
        raise UnsafeTarget(f"The address is not valid. Use the form {example}.") from None
    if parts.scheme != "https":
        raise UnsafeTarget(f"Use an https address. The {product} API is https only.")
    if not host:
        raise UnsafeTarget(f"The address has no host. Use the form {example}.")
    if parts.username or parts.password or "@" in parts.netloc:
        raise UnsafeTarget("Do not put a user name or password in the address. Type them in the fields below it.")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise UnsafeTarget(f"Give only the host and port, for example {example}.")
    port = port or 443
    if not 1 <= port <= 65535:
        raise UnsafeTarget("The port is not valid.")
    try:
        literal = ipaddress.ip_address(host)
        addrs = [str(literal)]
    except ValueError:
        literal = None
        try:
            infos = resolver(host, port, type=socket.SOCK_STREAM)
        except OSError:
            raise UnsafeTarget("That host name could not be found.") from None
        addrs = []
        for info in infos:
            a = info[4][0].split("%")[0]
            if a not in addrs:
                addrs.append(a)
        if not addrs:
            raise UnsafeTarget("That host name could not be found.")
    for a in addrs:
        kind = _classify(ipaddress.ip_address(a))
        if kind == "blocked":
            raise UnsafeTarget("That address is not allowed (loopback, link-local, metadata or reserved addresses are always refused).")
        if kind == "private" and not allow_private:
            raise UnsafeTarget("Private network addresses are switched off on this server. "
                               "On your own lab, set DEPLOY_ALLOW_PRIVATE_TARGETS=true (or WAZUH_ALLOW_PRIVATE_TARGETS=true) in .env and restart the backend.")
    return Target(host=host, port=port, ip=addrs[0], host_is_ip=literal is not None)
