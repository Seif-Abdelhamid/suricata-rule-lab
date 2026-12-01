from conftest import RULES, needs_suricata, needs_tshark

from ruleslab.harness import evaluate, rule_messages, tshark_evidence


def test_rule_messages_parses_every_rule():
    msgs = rule_messages(RULES)
    assert sorted(msgs) == [9000001, 9000002, 9000003, 9000004, 9000005]
    assert all(m.startswith("LAB ") for m in msgs.values())


@needs_suricata
def test_lab_rules_hit_every_attack_and_no_benign_traffic(pcaps):
    base = [(s, p) for s, p in pcaps if not s.name.startswith("evasion_")]
    scores, fired = evaluate(base, RULES)
    assert all(s.passed for s in scores.values()), {k: (v.fn, v.fp) for k, v in scores.items()}
    for name in ("ssh_admin_login", "dns_normal", "web_browsing"):
        assert fired[name] == set(), name


@needs_suricata
def test_known_evasions_are_missed(pcaps):
    """Documents the rules' limits: these attacks slip through by design."""
    ev = [(s, p) for s, p in pcaps if s.name.startswith("evasion_")]
    _, fired = evaluate(ev, RULES)
    assert fired == {"evasion_slow_ssh": set(), "evasion_short_dns_labels": set(), "evasion_modern_ua_beacon": set()}


@needs_suricata
def test_harness_flags_a_broken_rule_as_false_negative(pcaps, tmp_path):
    broken = tmp_path / "broken.rules"
    broken.write_text(RULES.read_text().replace('content:"MSIE 6.0"', 'content:"MSIE 5.5"'))
    base = [(s, p) for s, p in pcaps if not s.name.startswith("evasion_")]
    scores, _ = evaluate(base, broken)
    assert scores[9000003].fn == ["c2_beacon"] and not scores[9000003].passed


@needs_suricata
def test_harness_flags_an_overbroad_rule_as_false_positive(pcaps, tmp_path):
    broad = tmp_path / "broad.rules"
    broad.write_text(
        'alert http $HOME_NET any -> any any (msg:"LAB over-broad any /api/ request"; '
        'flow:established,to_server; http.uri; content:"/api/"; sid:9000099; rev:1;)\n'
    )
    base = [(s, p) for s, p in pcaps if not s.name.startswith("evasion_")]
    scores, _ = evaluate(base, broad)
    assert "web_browsing" in scores[9000099].fp


@needs_tshark
def test_tshark_shows_the_tunnel_labels(pcaps):
    path = {s.name: p for s, p in pcaps}["dns_tunnel"]
    rows = tshark_evidence(path, "dns.flags.response==0", ["dns.qry.name"])
    assert rows and all(len(r[0].split(".")[0]) >= 40 for r in rows)
