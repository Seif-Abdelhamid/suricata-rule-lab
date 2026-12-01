"""CLI: generate the lab PCAPs, run Suricata, print the score tables and tshark evidence.

  python -m ruleslab [--rules rules/lab.rules] [--out lab-out] [--seed 2027]

Exit status is 1 if any rule has a false negative or a false positive.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .harness import evaluate, per_scenario, summary_table, tshark_evidence
from .traffic import write_pcaps

EVIDENCE = [
    ("ssh_bruteforce", "tcp.flags.syn==1 && tcp.flags.ack==0", ["frame.time_relative", "ip.src", "tcp.dstport"]),
    ("dns_tunnel", "dns.flags.response==0", ["dns.qry.name"]),
    ("c2_beacon", "http.request", ["frame.time_relative", "http.user_agent", "http.request.uri"]),
    ("port_scan", "tcp.flags.syn==1 && tcp.flags.ack==0", ["frame.time_relative", "tcp.dstport"]),
    ("basic_auth", "http.authorization", ["http.host", "http.authbasic"]),
]


def main(argv: list[str] | None = None) -> int:
    """Run the lab end to end."""
    ap = argparse.ArgumentParser(prog="ruleslab")
    ap.add_argument("--rules", type=Path, default=Path(__file__).resolve().parent.parent / "rules" / "lab.rules")
    ap.add_argument("--out", type=Path, default=Path("lab-out"))
    ap.add_argument("--seed", type=int, default=2027)
    ap.add_argument("--evidence", action="store_true", help="print tshark evidence for each attack scenario")
    ap.add_argument("--evasion", action="store_true", help="also run the known-evasion scenarios (expected to be missed)")
    a = ap.parse_args(argv)

    pairs = write_pcaps(a.out / "pcaps", a.seed, evasion=a.evasion)
    scores, fired = evaluate(pairs, a.rules, a.out / "suricata")
    print("## Rules\n")
    print(summary_table(scores))
    print("\n## Scenarios\n")
    print(per_scenario(fired, pairs))
    if a.evidence:
        print("\n## tshark evidence\n")
        paths = {sc.name: p for sc, p in pairs}
        for name, flt, fields in EVIDENCE:
            rows = tshark_evidence(paths[name], flt, fields)
            print(f"### {name}  (`{flt}`)")
            for r in rows:
                print("    " + " | ".join(r))
    if a.evasion:
        missed = [sc.name for sc, _ in pairs if sc.name.startswith("evasion_") and not fired.get(sc.name)]
        print(f"\nKnown evasions missed by the current rules: {', '.join(missed) or 'none'}")
    return 0 if all(s.passed for s in scores.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
