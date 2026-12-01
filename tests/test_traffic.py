from scapy.utils import rdpcap

from ruleslab.traffic import all_scenarios, evasion_scenarios


def test_every_attack_has_expected_sids_and_benign_has_none():
    by_name = {s.name: s for s in all_scenarios()}
    for name in ("ssh_bruteforce", "dns_tunnel", "c2_beacon", "port_scan", "basic_auth"):
        assert by_name[name].expected, name
    for name in ("ssh_admin_login", "dns_normal", "web_browsing"):
        assert by_name[name].expected == set(), name


def test_generation_is_deterministic():
    a = [bytes(p) for s in all_scenarios(7) for p in s.packets]
    b = [bytes(p) for s in all_scenarios(7) for p in s.packets]
    assert a == b


def test_timestamps_increase_within_each_scenario():
    for s in all_scenarios() + evasion_scenarios():
        times = [float(p.time) for p in s.packets]
        assert times == sorted(times), s.name


def test_tcp_sessions_are_complete(pcaps):
    path = {s.name: p for s, p in pcaps}["web_browsing"]
    flags = [str(p["TCP"].flags) for p in rdpcap(str(path)) if p.haslayer("TCP")]
    assert flags.count("S") == 4 and flags.count("SA") == 4 and flags.count("FA") == 8


def test_slow_brute_force_never_has_five_attempts_in_sixty_seconds():
    slow = next(s for s in evasion_scenarios() if s.name == "evasion_slow_ssh")
    syns = [float(p.time) for p in slow.packets if p.haslayer("TCP") and str(p["TCP"].flags) == "S"]
    assert all(syns[i + 4] - syns[i] > 60 for i in range(len(syns) - 4))
