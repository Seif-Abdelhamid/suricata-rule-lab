"""Generate labeled synthetic traffic as PCAP files.

Every scenario is built from scratch with scapy: complete TCP handshakes, payloads
and teardowns, so Suricata's app-layer parsers (HTTP, DNS, SSH) see real sessions.
Nothing is captured from a live network and no malware samples are used.

Each scenario carries the set of rule SIDs that *should* fire on it. Benign
scenarios expect none, which is how the harness measures false positives.
"""

from __future__ import annotations

import base64
import random
from dataclasses import dataclass, field
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, TCP, UDP
from scapy.packet import Packet, Raw
from scapy.utils import wrpcap

CLIENT = "10.10.0.15"  # inside HOME_NET
ATTACKER = "203.0.113.66"  # TEST-NET-3, never routable
SERVER = "10.10.0.20"
WEB = "198.51.100.10"  # TEST-NET-2
RESOLVER = "10.10.0.53"

# SIDs of the lab rules (rules/lab.rules)
SID_SSH_BRUTE = 9000001
SID_DNS_TUNNEL = 9000002
SID_C2_BEACON = 9000003
SID_PORT_SCAN = 9000004
SID_BASIC_AUTH = 9000005


@dataclass
class Scenario:
    """A named PCAP with the rule SIDs expected to fire on it."""

    name: str
    description: str
    expected: set[int]
    packets: list[Packet] = field(default_factory=list)


class Clock:
    """Monotonic packet timestamps so thresholds and windows behave like real time."""

    def __init__(self, start: float = 1_790_000_000.0) -> None:
        """Start the clock at a fixed epoch so PCAPs are reproducible."""
        self.t = start

    def tick(self, dt: float = 0.001) -> float:
        """Advance by dt seconds and return the new time."""
        self.t += dt
        return self.t


def _stamp(pkts: list[Packet], clock: Clock, gap: float = 0.001) -> list[Packet]:
    for p in pkts:
        p.time = clock.tick(gap)
    return pkts


def tcp_session(src: str, dst: str, dport: int, request: bytes, response: bytes, clock: Clock, sport: int | None = None) -> list[Packet]:
    """A full TCP conversation: handshake, one request, one response, FIN teardown."""
    sport = sport or random.randint(40000, 60000)
    cs, ss = random.randint(1, 2**31), random.randint(1, 2**31)
    c, s = IP(src=src, dst=dst), IP(src=dst, dst=src)
    pkts = [
        c / TCP(sport=sport, dport=dport, flags="S", seq=cs),
        s / TCP(sport=dport, dport=sport, flags="SA", seq=ss, ack=cs + 1),
        c / TCP(sport=sport, dport=dport, flags="A", seq=cs + 1, ack=ss + 1),
    ]
    cs += 1
    ss += 1
    if request:
        pkts += [
            c / TCP(sport=sport, dport=dport, flags="PA", seq=cs, ack=ss) / Raw(request),
            s / TCP(sport=dport, dport=sport, flags="A", seq=ss, ack=cs + len(request)),
        ]
        cs += len(request)
    if response:
        pkts += [
            s / TCP(sport=dport, dport=sport, flags="PA", seq=ss, ack=cs) / Raw(response),
            c / TCP(sport=sport, dport=dport, flags="A", seq=cs, ack=ss + len(response)),
        ]
        ss += len(response)
    pkts += [
        c / TCP(sport=sport, dport=dport, flags="FA", seq=cs, ack=ss),
        s / TCP(sport=dport, dport=sport, flags="FA", seq=ss, ack=cs + 1),
        c / TCP(sport=sport, dport=dport, flags="A", seq=cs + 1, ack=ss + 1),
    ]
    return _stamp(pkts, clock)


def dns_query(name: str, clock: Clock, answer: str = "198.51.100.7") -> list[Packet]:
    """One DNS A query and its answer."""
    qid = random.randint(1, 65535)
    sport = random.randint(40000, 60000)
    q = IP(src=CLIENT, dst=RESOLVER) / UDP(sport=sport, dport=53) / DNS(id=qid, rd=1, qd=DNSQR(qname=name))
    r = (
        IP(src=RESOLVER, dst=CLIENT)
        / UDP(sport=53, dport=sport)
        / DNS(id=qid, qr=1, aa=0, rd=1, ra=1, qd=DNSQR(qname=name), an=DNSRR(rrname=name, rdata=answer, ttl=60))
    )
    return _stamp([q, r], clock)


def http_get(path: str, host: str, ua: str, extra_headers: str = "") -> bytes:
    """A minimal HTTP/1.1 GET request."""
    return f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {ua}\r\n{extra_headers}Accept: */*\r\n\r\n".encode()


HTTP_OK = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 13\r\n\r\n<html></html>"
SSH_BANNER_S = b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n"
SSH_BANNER_C = b"SSH-2.0-libssh2_1.11.0\r\n"
BROWSER_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
BEACON_UA = "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)"  # legacy UA used by many commodity implants


def ssh_bruteforce(clock: Clock, attempts: int = 12) -> Scenario:
    """Many short SSH sessions from one external host in under a minute."""
    pkts: list[Packet] = []
    for _ in range(attempts):
        pkts += tcp_session(ATTACKER, SERVER, 22, SSH_BANNER_C, SSH_BANNER_S, clock)
        clock.tick(2.0)
    return Scenario("ssh_bruteforce", f"{attempts} SSH connections from one source in ~{attempts * 2}s", {SID_SSH_BRUTE}, pkts)


def ssh_admin_login(clock: Clock) -> Scenario:
    """Benign: one admin opens two SSH sessions a minute apart."""
    pkts = tcp_session(CLIENT, SERVER, 22, SSH_BANNER_C, SSH_BANNER_S, clock)
    clock.tick(60)
    pkts += tcp_session(CLIENT, SERVER, 22, SSH_BANNER_C, SSH_BANNER_S, clock)
    return Scenario("ssh_admin_login", "two SSH sessions a minute apart", set(), pkts)


def dns_tunnel(clock: Clock, chunks: int = 8) -> Scenario:
    """Data exfiltration encoded into long DNS subdomain labels."""
    secret = b"customer_export_2026.csv:" + bytes(random.getrandbits(8) for _ in range(180))
    enc = base64.b32encode(secret).decode().rstrip("=").lower()
    pkts: list[Packet] = []
    for i in range(chunks):
        label = enc[i * 50 : (i + 1) * 50] or "x" * 50
        pkts += dns_query(f"{label}.{i}.exfil-lab.example.", clock)
        clock.tick(0.5)
    return Scenario("dns_tunnel", f"{chunks} queries carrying 50-char encoded labels", {SID_DNS_TUNNEL}, pkts)


def dns_normal(clock: Clock) -> Scenario:
    """Benign: everyday lookups, including a long-but-legitimate CDN name."""
    names = [
        "www.example.com.",
        "login.microsoftonline.com.",
        "api.github.com.",
        "d1a2b3c4d5e6f7.cloudfront.net.",  # 14-char hash label: common and legitimate
        "a1b2c3d4-e5f6-7890-abcd-ef1234567890.blob.core.windows.net.",  # GUID label with hyphens
        "fonts.googleapis.com.",
    ]
    pkts: list[Packet] = []
    for n in names:
        pkts += dns_query(n, clock)
        clock.tick(1.0)
    return Scenario("dns_normal", "six ordinary lookups including CDN and GUID-style names", set(), pkts)


def c2_beacon(clock: Clock, beats: int = 6) -> Scenario:
    """An implant checking in every 30s with a legacy UA to a fixed path."""
    pkts: list[Packet] = []
    for i in range(beats):
        req = http_get(f"/api/v1/beacon?id=7f3a&seq={i}", "cdn-update-lab.example", BEACON_UA)
        pkts += tcp_session(CLIENT, WEB, 80, req, HTTP_OK, clock)
        clock.tick(30.0)
    return Scenario("c2_beacon", f"{beats} check-ins 30s apart, legacy MSIE 6 UA", {SID_C2_BEACON}, pkts)


def web_browsing(clock: Clock) -> Scenario:
    """Benign: a browser loading a few pages, including an /api/ path."""
    pkts: list[Packet] = []
    for path in ["/", "/api/v1/products", "/static/app.js", "/login"]:
        pkts += tcp_session(CLIENT, WEB, 80, http_get(path, "shop.example", BROWSER_UA), HTTP_OK, clock)
        clock.tick(3.0)
    return Scenario("web_browsing", "a browser loading four pages", set(), pkts)


def port_scan(clock: Clock, ports: int = 40) -> Scenario:
    """SYN scan: one SYN per port, RST from the target, all within a few seconds."""
    pkts: list[Packet] = []
    for port in random.sample(range(1, 1024), ports):
        sport = random.randint(40000, 60000)
        pkts += _stamp(
            [
                IP(src=ATTACKER, dst=SERVER) / TCP(sport=sport, dport=port, flags="S", seq=random.randint(1, 2**31)),
                IP(src=SERVER, dst=ATTACKER) / TCP(sport=port, dport=sport, flags="RA", seq=0, ack=1),
            ],
            clock,
            gap=0.05,
        )
    return Scenario("port_scan", f"SYN scan of {ports} ports in ~{ports * 0.1:.0f}s", {SID_PORT_SCAN}, pkts)


def basic_auth(clock: Clock) -> Scenario:
    """Credentials sent in an HTTP Basic header over plaintext port 80."""
    cred = base64.b64encode(b"svc_backup:Summer2026!").decode()
    req = http_get("/admin/export", "intranet-lab.example", BROWSER_UA, f"Authorization: Basic {cred}\r\n")
    return Scenario(
        "basic_auth",
        "HTTP Basic credentials over cleartext HTTP",
        {SID_BASIC_AUTH},
        tcp_session(CLIENT, WEB, 80, req, HTTP_OK, clock),
    )


def evasion_scenarios(seed: int = 2027) -> list[Scenario]:
    """Malicious traffic shaped to slip under the lab rules (documents their limits).

    Expected SIDs are empty on purpose: the rules are *known* to miss these, and the
    tests assert that, so a future rule change that closes a gap shows up as a diff.
    """
    random.seed(seed + 1)
    clock = Clock(1_790_100_000.0)
    slow_brute: list[Packet] = []
    for _ in range(12):  # one attempt every 15 s: never 5 inside a 60 s window
        slow_brute += tcp_session(ATTACKER, SERVER, 22, SSH_BANNER_C, SSH_BANNER_S, clock)
        clock.tick(15.0)
    short_tunnel: list[Packet] = []
    for i in range(10):  # 30-char labels stay under the 40-char threshold
        short_tunnel += dns_query(f"{''.join(random.choices('abcdefghijklmnopqrstuvwxyz234567', k=30))}.{i}.exfil-lab.example.", clock)
    modern_ua_beacon: list[Packet] = []
    for i in range(4):  # same beacon, but a current browser UA
        req = http_get(f"/api/v1/beacon?id=7f3a&seq={i}", "cdn-update-lab.example", BROWSER_UA)
        modern_ua_beacon += tcp_session(CLIENT, WEB, 80, req, HTTP_OK, clock)
        clock.tick(30.0)
    return [
        Scenario("evasion_slow_ssh", "12 SSH attempts 15 s apart (under 5/60 s)", set(), slow_brute),
        Scenario("evasion_short_dns_labels", "tunnel using 30-char labels", set(), short_tunnel),
        Scenario("evasion_modern_ua_beacon", "beacon with a current Chrome UA", set(), modern_ua_beacon),
    ]


def all_scenarios(seed: int = 2027) -> list[Scenario]:
    """Every scenario, deterministic for a given seed."""
    random.seed(seed)
    clock = Clock()
    return [
        ssh_bruteforce(clock),
        ssh_admin_login(clock),
        dns_tunnel(clock),
        dns_normal(clock),
        c2_beacon(clock),
        web_browsing(clock),
        port_scan(clock),
        basic_auth(clock),
    ]


def write_pcaps(outdir: Path, seed: int = 2027, evasion: bool = False) -> list[tuple[Scenario, Path]]:
    """Write one PCAP per scenario and return (scenario, path) pairs."""
    outdir.mkdir(parents=True, exist_ok=True)
    out = []
    for sc in all_scenarios(seed) + (evasion_scenarios(seed) if evasion else []):
        path = outdir / f"{sc.name}.pcap"
        wrpcap(str(path), sc.packets)
        out.append((sc, path))
    return out
