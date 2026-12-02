import pytest

from vardrrunner.egress_rules import ruleset


def policy(**changes):
    args = dict(
        protected=["192.0.2.0/24"],
        grants=[],
        map_addresses=["192.0.2.3"],
        map_port=8443,
        dns_addresses=["127.0.0.11"],
        hard_protected=["192.0.2.1"],
    )
    return ruleset(**(args | changes))


def test_exact_exceptions_and_kernel_order():
    text = policy(grants=[("::ffff:192.0.2.10", "TCP", 8080), ("2001:db8::2", "udp", 5353)])
    map_access = "meta skgid 10002 ip daddr 192.0.2.3 tcp dport 8443 accept"
    dns = 'oifname "lo" ip daddr 127.0.0.11 udp dport 53 accept'
    grant = "ip daddr 192.0.2.10 tcp dport 8080 accept"
    assert "hook output priority -110; policy drop;" in text
    assert text.index(map_access) < text.index('oifname "lo" drop')
    assert text.index(dns) < text.index('oifname "lo" drop') < text.index(grant)
    assert text.index(grant) < text.index("ip daddr { 192.0.2.0/24 } drop")
    assert "ip6 daddr 2001:db8::2 udp dport 5353 accept" in text
    assert "ct original ip daddr 127.0.0.11 ct original proto-dst 53 accept" in text
    assert "established" not in text
    assert text.startswith("destroy table inet vardr_egress\n")
    assert "flush ruleset" not in text


def test_management_sockets_cannot_fall_through_to_workload_permissions():
    text = policy(grants=[("192.0.2.10", "tcp", 8080)])
    stop = text.index("meta skgid 10002 drop")
    assert text.index("meta skgid 10002 ip daddr 192.0.2.3 tcp dport 8443 accept") < stop
    assert text.index("ct original proto-dst 53 accept") < stop
    assert stop < text.index("ip daddr 192.0.2.10 tcp dport 8080 accept")
    assert stop < text.index("meta l4proto { tcp, udp } accept")


def test_no_blanket_private_or_configured_dns_exception():
    rules = policy(protected=[], hard_protected=[], dns_addresses=["192.0.2.9", "2001:db8::53"])
    assert "10.0.0.0/8" not in rules and "192.168.0.0/16" not in rules
    assert "meta l4proto { tcp, udp } accept" in rules
    assert "ct direction reply" not in rules and "dport 53 accept" not in rules
    assert "meta pkttype { broadcast, multicast } drop" in rules


@pytest.mark.parametrize(
    "address",
    [
        "::",
        "0.0.0.0",
        "239.1.1.1",
        "ff02::1",
        "127.0.0.1",
        "fe80::a",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "169.254.170.23",
        "fd00:ec2::254",
        "fd20:ce::254",
        "100.100.100.200",
        "168.63.129.16",
        "192.0.2.1",
        "192.0.2.3",
        "192.0.2.240",
        "64:ff9b::7f00:1",
    ],
)
def test_infrastructure_is_ungrantable(address):
    with pytest.raises(ValueError, match="cannot open infrastructure"):
        policy(
            hard_protected=["192.0.2.1", "::ffff:192.0.2.240/124"], grants=[(address, "TCP", 8443)]
        )


@pytest.mark.parametrize(
    "changes",
    [
        {"map_addresses": ["srv.example"]},
        {"map_addresses": ["fd20:ce::254"]},
        {"dns_addresses": ["127.0.0.1\naccept"]},
        {"protected": ["192.0.2.1/24"]},
        {"hard_protected": ["fe80::1%eth0"]},
        {"map_port": True},
        {"map_port": 65536},
        {"protected": "192.0.2.0/24"},
        {"grants": [["192.0.2.8", "tcp"]]},
        {"grants": [["192.0.2.8/32", "tcp", 8]]},
        {"grants": [["target.example", "tcp", 80]]},
        {"grants": [["192.0.2.8", "icmp", 8]]},
        {"grants": [["192.0.2.8", "udp", "53"]]},
        {"grants": [["192.0.2.8", "tcp", 0]]},
        {"grants": [["fe80::1%lo", "tcp", 80]]},
    ],
)
def test_malformed_policy_is_refused(changes):
    with pytest.raises(ValueError):
        policy(**changes)
