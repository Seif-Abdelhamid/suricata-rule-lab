"""Run Suricata offline over labeled PCAPs and score each rule.

For every scenario PCAP the harness runs `suricata -r <pcap>` with only the rules
under test, reads the alerts from eve.json, and compares the fired SIDs with the
scenario's expected SIDs:

  true positive  = expected and fired
  false negative = expected but silent
  false positive = fired on a scenario that did not expect it

A rule passes when it has no false negatives and no false positives across the set.
"""

from __future__ import annotations

import json
import shutil
import subprocess  # nosec B404 - fixed argv, no shell
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from .traffic import Scenario

# Minimal Suricata config: only what offline rule testing needs.
SURICATA_YAML = """%YAML 1.1
---
vars:
  address-groups:
    HOME_NET: "[10.0.0.0/8,192.168.0.0/16,172.16.0.0/12]"
    EXTERNAL_NET: "!$HOME_NET"
  port-groups:
    HTTP_PORTS: "80"
    SSH_PORTS: "22"
default-log-dir: {logdir}
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - alert
app-layer:
  protocols:
    http:
      enabled: yes
    dns:
      tcp:
        enabled: yes
      udp:
        enabled: yes
    ssh:
      enabled: yes
    tls:
      enabled: yes
stream:
  checksum-validation: no
detect:
  profile: low
logging:
  default-log-level: warning
  outputs:
    - console:
        enabled: yes
"""


class SuricataNotFound(RuntimeError):
    """Raised when the suricata binary is not on PATH."""


@dataclass
class RuleScore:
    """Outcome of one rule across all scenarios."""

    sid: int
    msg: str = ""
    tp: list[str] = field(default_factory=list)
    fn: list[str] = field(default_factory=list)
    fp: list[str] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        """True when the rule fired exactly where expected."""
        return not self.fn and not self.fp


def suricata_bin() -> str:
    """Return the suricata executable or raise SuricataNotFound."""
    path = shutil.which("suricata")
    if not path:
        raise SuricataNotFound("suricata not found on PATH")
    return path


def run_suricata(pcap: Path, rules: Path, workdir: Path) -> list[dict]:
    """Run Suricata on one PCAP with one rules file; return the alert events."""
    workdir.mkdir(parents=True, exist_ok=True)
    cfg = workdir / "suricata.yaml"
    cfg.write_text(SURICATA_YAML.format(logdir=workdir))
    proc = subprocess.run(  # nosec B603 - fixed argv
        [
            suricata_bin(),
            "-c",
            str(cfg),
            "-S",
            str(rules),
            "-r",
            str(pcap),
            "-l",
            str(workdir),
            "-k",
            "none",
            "--runmode",
            "single",
        ],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"suricata failed on {pcap.name}: {proc.stderr.strip()[-800:]}")
    eve = workdir / "eve.json"
    if not eve.exists():
        return []
    return [e for e in (json.loads(line) for line in eve.read_text().splitlines() if line.strip()) if e.get("event_type") == "alert"]


def rule_messages(rules: Path) -> dict[int, str]:
    """Map SID -> msg from a rules file (for readable reports)."""
    out = {}
    for line in rules.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "sid:" not in line:
            continue
        sid = int(line.split("sid:")[1].split(";")[0])
        msg = line.split('msg:"')[1].split('"')[0] if 'msg:"' in line else ""
        out[sid] = msg
    return out


def evaluate(
    pairs: list[tuple[Scenario, Path]], rules: Path, workroot: Path | None = None
) -> tuple[dict[int, RuleScore], dict[str, set[int]]]:
    """Score every rule in `rules` against every (scenario, pcap) pair."""
    msgs = rule_messages(rules)
    scores = {sid: RuleScore(sid, msg) for sid, msg in msgs.items()}
    fired_by_scenario: dict[str, set[int]] = {}
    with tempfile.TemporaryDirectory() as tmp:
        root = workroot or Path(tmp)
        for sc, pcap in pairs:
            alerts = run_suricata(pcap, rules, root / sc.name)
            fired = {int(a["alert"]["signature_id"]) for a in alerts}
            fired_by_scenario[sc.name] = fired
            for sid, score in scores.items():
                if sid in sc.expected and sid in fired:
                    score.tp.append(sc.name)
                elif sid in sc.expected:
                    score.fn.append(sc.name)
                elif sid in fired:
                    score.fp.append(sc.name)
    return scores, fired_by_scenario


def summary_table(scores: dict[int, RuleScore]) -> str:
    """Markdown table: one row per rule."""
    rows = ["| SID | Rule | TP | FN | FP | Result |", "|---|---|---|---|---|---|"]
    for sid in sorted(scores):
        s = scores[sid]
        rows.append(
            f"| {sid} | {s.msg} | {len(s.tp)} | {', '.join(s.fn) or 0} | {', '.join(s.fp) or 0} | {'PASS' if s.passed else 'FAIL'} |"
        )
    return "\n".join(rows)


def per_scenario(fired: dict[str, set[int]], pairs: list[tuple[Scenario, Path]]) -> str:
    """Markdown table: expected vs fired SIDs per scenario."""
    rows = ["| Scenario | Expected | Fired |", "|---|---|---|"]
    for sc, _ in pairs:
        rows.append(f"| {sc.name} | {sorted(sc.expected) or '-'} | {sorted(fired.get(sc.name, set())) or '-'} |")
    return "\n".join(rows)


def tshark_evidence(pcap: Path, display_filter: str, fields: list[str], limit: int = 5) -> list[list[str]]:
    """Extract packet fields with tshark (Wireshark CLI) to show why a rule fired."""
    tshark = shutil.which("tshark")
    if not tshark:
        return []
    argv = [tshark, "-r", str(pcap), "-Y", display_filter, "-T", "fields", *[arg for f in fields for arg in ("-e", f)]]
    out = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False).stdout  # nosec B603
    return [line.split("\t") for line in out.splitlines()[:limit] if line.strip()]
