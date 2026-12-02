"""Build the per-job nftables output policy for a private Linux network namespace."""

import ipaddress

_HARD_DENY = (
    "0.0.0.0/8",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "::/128",
    "ff00::/8",
    # IPv4-mapped sockets send IPv4 packets. Reject mapped addresses on the wire
    # and standard transition prefixes that could translate past an IPv4 rule.
    "::ffff:0:0/96",
    "64:ff9b::/96",
    "64:ff9b:1::/48",
    "2002::/16",
    "2001::/32",
)
_METADATA = (
    "169.254.0.0/16",
    "100.100.100.200",
    "168.63.129.16",
    "192.0.0.192",
    "fd00:ec2::/112",
    "fd20:ce::254",
)
_HOST_LOCAL = ("127.0.0.0/8", "::1", "fe80::/10")
_MAPPED = ipaddress.IPv6Network("::ffff:0:0/96")
_HARD_NETWORKS = tuple(ipaddress.ip_network(value) for value in _HARD_DENY)


def _literal(value: str) -> str:
    if not isinstance(value, str) or "%" in value:
        raise ValueError("An unscoped IP literal is required")
    return value


def _address(value):
    ip = ipaddress.ip_address(_literal(value))
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _network(value):
    network = ipaddress.ip_network(_literal(value))
    if network.version == 6 and network.subnet_of(_MAPPED):
        return ipaddress.IPv4Network((network.network_address.ipv4_mapped, network.prefixlen - 96))
    return network


def _port(value):
    if type(value) is not int or not 1 <= value <= 65535:
        raise ValueError("A numeric port from 1 to 65535 is required")
    return value


def _drops(networks):
    lines = []
    for family, keyword in ((4, "ip"), (6, "ip6")):
        members = ipaddress.collapse_addresses(net for net in networks if net.version == family)
        values = ", ".join(str(net) for net in members)
        if values:
            lines.append(f"{keyword} daddr {{ {values} }} drop")
    return lines


def ruleset(
    protected: list[str],
    grants: list[tuple[str, str, int]],
    map_addresses: list[str],
    map_port: int,
    dns_addresses: list[str],
    *,
    hard_protected: list[str] | None = None,
) -> str:
    """Return an atomic replacement for this namespace's vardr_egress table.

    The caller supplies trusted topology and the current job's verified grants.
    A grant is one exact address, TCP/UDP protocol, and destination port.
    """
    if hard_protected is None:
        hard_protected = []
    if not all(
        isinstance(items, list)
        for items in (protected, grants, map_addresses, dns_addresses, hard_protected)
    ):
        raise ValueError("Expected lists of egress policy inputs")
    map_port = _port(map_port)
    maps = {_address(item) for item in map_addresses}
    resolvers = {_address(item) for item in dns_addresses}
    protected_nets = [_network(value) for value in protected]
    reserved = [*_HARD_NETWORKS, *(_network(value) for value in _METADATA)]
    infrastructure = [_network(value) for value in (*_HOST_LOCAL, *hard_protected)]
    infrastructure.extend(ipaddress.ip_network(ip) for ip in maps)

    rules = [
        "ip hdrlength != 5 drop",
        "exthdr rt exists drop",
        # Kernel IPv6 neighbor discovery must work before ordinary IPv6 unicast.
        "ip6 hoplimit 255 ip6 daddr ff02::1:ff00:0/104 icmpv6 type nd-neighbor-solicit accept",
        "ip6 hoplimit 255 ip6 daddr fe80::/10 icmpv6 type nd-neighbor-advert accept",
        "meta pkttype { broadcast, multicast } drop",
        *_drops(reserved),
    ]
    for ip in sorted(maps, key=lambda addr: (addr.version, int(addr))):
        if any(ip in network for network in reserved):
            raise ValueError("Map requires a unicast address outside reserved infrastructure")
        keyword = "ip" if ip.version == 4 else "ip6"
        rules.append(f"meta skgid 10002 {keyword} daddr {ip} tcp dport {map_port} accept")
    if ipaddress.IPv4Address("127.0.0.11") in resolvers:
        # Docker redirects its embedded DNS to an ephemeral port in OUTPUT.
        # Its loopback reply is allowed only for this originally addressed flow.
        rules.extend(
            (
                'oifname "lo" ip daddr 127.0.0.11 udp dport 53 accept',
                'oifname "lo" ip daddr 127.0.0.11 tcp dport 53 accept',
                'oifname "lo" ip saddr 127.0.0.11 meta l4proto { tcp, udp } ct direction reply '
                "ct original ip daddr 127.0.0.11 ct original proto-dst 53 accept",
            )
        )
    # A later DNS answer must not give a management socket the ordinary
    # workload's wider TCP/UDP permissions.
    rules.append("meta skgid 10002 drop")
    # Linux routes locally assigned destinations through lo, even when the
    # address belongs to another interface. This works without nft_fib_inet.
    rules.append('oifname "lo" drop')
    rules.extend(_drops(infrastructure))
    for grant in grants:
        if not isinstance(grant, (tuple, list)) or len(grant) != 3:
            raise ValueError("A grant requires an exact address, protocol, and port")
        address, protocol, port = grant
        ip = _address(address)
        if not isinstance(protocol, str) or protocol.lower() not in ("tcp", "udp"):
            raise ValueError("A grant requires TCP or UDP")
        if any(ip in network for network in (*reserved, *infrastructure)):
            raise ValueError("Job grants cannot open infrastructure destinations")
        keyword = "ip" if ip.version == 4 else "ip6"
        rules.append(f"{keyword} daddr {ip} {protocol.lower()} dport {_port(port)} accept")
    rules.extend(
        (
            *_drops(protected_nets),
            "meta l4proto { tcp, udp } accept",
            "icmp type { echo-request, echo-reply } accept",
            "icmpv6 type { echo-request, echo-reply } accept",
        )
    )
    lines = [
        "destroy table inet vardr_egress",
        "table inet vardr_egress {",
        "  chain output {",
        "    type filter hook output priority -110; policy drop;",
        *("    " + rule for rule in rules),
        "  }",
        "}",
    ]
    return "\n".join(lines) + "\n"
