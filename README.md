# suricata-rule-lab

Regression-test Suricata IDS rules before they reach a sensor. The lab generates labeled
attack and normal traffic as PCAPs, runs Suricata offline with only the rules under test,
and scores every rule: hits, misses, false positives, and the evasions it is known to miss.
Then `tshark` (Wireshark's CLI) shows the packet evidence behind each alert.

```
$ python -m ruleslab --evasion
| SID     | Rule                                                        | TP | FN | FP | Result |
| 9000001 | LAB SSH brute force - 5+ connections in 60s from one source | 1  | 0  | 0  | PASS   |
| 9000002 | LAB DNS query with 40+ char label (possible tunneling)      | 1  | 0  | 0  | PASS   |
| 9000003 | LAB HTTP beacon - legacy MSIE 6.0 user agent                | 1  | 0  | 0  | PASS   |
| 9000004 | LAB TCP SYN port scan - 20+ SYNs in 10s                     | 1  | 0  | 0  | PASS   |
| 9000005 | LAB HTTP Basic credentials over cleartext HTTP              | 1  | 0  | 0  | PASS   |

Known evasions missed by the current rules: evasion_slow_ssh, evasion_short_dns_labels, evasion_modern_ua_beacon
```

(Suricata 8.0.8, tshark 4.6.10, seed 2027.)

## The problem

Detection engineers and SOC teams write IDS rules from threat reports, but a rule is
usually only checked against the one sample that inspired it. Two failure modes then
reach production:

- **Silent rules.** A typo in a content match or a threshold that's too strict, so the rule never fires.
- **Noisy rules.** Too broad, so it fires on normal traffic and analysts learn to ignore it.

This lab makes both visible before deployment. Every rule runs against attack traffic it
**must** catch and normal traffic it **must not** catch, and a CI job fails on any miss
or false positive. It also keeps a set of **known evasions**, attacks shaped to slip under
the current rules, so a rule's blind spots are written down and tested, not discovered
during an incident.

**Intended users:** SOC analysts and detection engineers maintaining local Suricata rules;
students learning how Suricata rules, thresholds and app-layer keywords behave.

## Existing tools and the gap

| Tool                                                              | What it does                                                                                                    | Gap this lab fills                                                                                                                    |
| ----------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| [Dalton](https://github.com/secureworks/dalton) (Secureworks) | Runs PCAPs against Suricata, Snort and Zeek sensors with chosen rulesets through a web UI (deployed with Docker Compose); includes Flowsynth for building PCAPs in the browser | Results are reviewed per job; there is no labeled benign baseline, no per-rule false-positive/false-negative score and no CI gate for a ruleset |
| [suricata-verify](https://github.com/OISF/suricata-verify) (OISF) | Suricata's own regression suite: each test is a PCAP + config + expected output                                 | Built to test the **engine**; you write expected counts by hand per test, with no benign-baseline scoring for a ruleset               |
| Running `suricata -r` by hand                                     | Ad-hoc checks                                                                                                   | No labels, no repeatability, no CI gate                                                                                               |

This lab is a small Python harness (no Docker, no downloaded PCAPs): traffic is generated
from code with fixed seeds, every scenario carries its expected SIDs, and the score
separates misses from false positives.

## How it works

```
ruleslab/traffic.py   scapy → labeled PCAPs (full TCP handshakes, HTTP, DNS, SSH banners)
rules/lab.rules       the rules under test (local SIDs 9000001–9000005)
ruleslab/harness.py   suricata -r <pcap> -S rules  →  eve.json alerts  →  TP / FN / FP per rule
                      tshark -Y <filter> -T fields  →  packet evidence for each alert
ruleslab/__main__.py  CLI: tables, evidence, known-evasion report; exit 1 on any FN/FP
```

### Scenarios

| Scenario                   | Kind       | Traffic                                                              | Expected          |
| -------------------------- | ---------- | -------------------------------------------------------------------- | ----------------- |
| `ssh_bruteforce`           | attack     | 12 SSH sessions from one external host, 2 s apart                    | 9000001           |
| `dns_tunnel`               | attack     | 8 queries carrying 50-char base32 labels (exfiltrated file)          | 9000002           |
| `c2_beacon`                | attack     | 6 HTTP check-ins every 30 s, legacy MSIE 6.0 user agent              | 9000003           |
| `port_scan`                | attack     | SYN to 40 ports in ~4 s, RST replies                                 | 9000004           |
| `basic_auth`               | attack     | HTTP Basic credentials over port 80                                  | 9000005           |
| `ssh_admin_login`          | normal     | two SSH sessions a minute apart                                      | none              |
| `dns_normal`               | normal     | six lookups incl. a CloudFront hash label and a GUID-style blob name | none              |
| `web_browsing`             | normal     | browser loads 4 pages incl. `/api/v1/products`                       | none              |
| `evasion_slow_ssh`         | known miss | 12 SSH attempts 15 s apart (never 5 in 60 s)                         | none (documented) |
| `evasion_short_dns_labels` | known miss | tunnel using 30-char labels                                          | none (documented) |
| `evasion_modern_ua_beacon` | known miss | the same beacon with a current Chrome UA                             | none (documented) |

All addresses are private (`10.10.0.0/16`) or documentation ranges (`203.0.113.0/24`,
`198.51.100.0/24`); nothing is sent on a network.

### Rule design notes

- **SSH brute force (9000001):** `flags:S,12` counts connection attempts, not packets; `threshold: type both` alerts once per source per window instead of flooding.
- **DNS tunneling (9000002):** `dns.query` + a 40-character base32/hex label. The normal set deliberately includes a 14-char CloudFront label and a hyphenated GUID label, so the threshold is tested against real-looking names.
- **Beacon (9000003):** matches the user agent in the HTTP app layer (`http.user_agent`), not raw bytes, so it isn't fooled by TCP segmentation.
- **Port scan (9000004):** 20 SYNs in 10 s from one external source.
- **Cleartext credentials (9000005):** `http.header` content match for `Authorization: Basic`.

### Proving the harness itself works

The tests don't just check that the rules pass. They also check that the harness would
catch a bad rule:

- changing the beacon rule's content to `MSIE 5.5` is reported as a **false negative** on `c2_beacon`;
- an over-broad rule matching any `/api/` URI is reported as a **false positive** on `web_browsing`;
- the three evasion scenarios are asserted to stay silent, so closing a gap shows up as a test diff.

## tshark evidence

`python -m ruleslab --evidence` prints the packets behind each alert, for example:

```
### dns_tunnel  (`dns.flags.response==0`)
    mn2xg5dpnvsxex3fpbyg64tul4zdamrwfzrxg5r2selmelkfsy.0.exfil-lab.example
### c2_beacon  (`http.request`)
    0.003000000 | Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1) | /api/v1/beacon?id=7f3a&seq=0
    30.012999000 | Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1) | /api/v1/beacon?id=7f3a&seq=1
### basic_auth  (`http.authorization`)
    intranet-lab.example | svc_backup:Summer2026!
```

The PCAPs in `lab-out/pcaps/` open directly in Wireshark.

## Kibana dashboard

`python -m ruleslab.elastic --out lab-out` loads every alert from the lab run into a local
Elasticsearch index (`suricata-lab-alerts`, typed mapping for IPs, ports and SIDs) and creates a
Kibana data view and dashboard through the saved-objects API: alerts over time by rule, alerts by
rule, alerts by scenario, and alert sources.

![Kibana dashboard of the lab's Suricata alerts](docs/kibana-dashboard.png)

From the 2027-seed run: 11 alerts, 7 from the DNS tunneling rule (one per tunneling query) and
1 from each of the other four rules, all on the attack scenarios and none on normal traffic.

Run Elasticsearch and Kibana 8.x locally (bound to `127.0.0.1`, e.g. the official tarballs or
`docker compose -f kibana/docker-compose.yml up`); the loader refuses any non-localhost URL.

## Setup

Requirements: Suricata 7 or 8, tshark (optional, for evidence), Python 3.10+.

```bash
# macOS
brew install suricata wireshark
# Ubuntu
sudo add-apt-repository ppa:oisf/suricata-stable && sudo apt install suricata tshark

python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
python -m ruleslab --evasion --evidence # writes lab-out/, exit 1 on any miss or false positive
pytest -q                               # 11 tests
```

## Adding your own rules

1. Put the rules in a file and run `python -m ruleslab --rules my.rules`.
2. Add a scenario in `ruleslab/traffic.py`: build packets with `tcp_session`, `dns_query`
   or raw scapy, and set `expected={your_sid}`. Add at least one normal scenario that the
   rule must **not** fire on.
3. When you find an evasion you can't detect yet, add it to `evasion_scenarios()`. The test
   suite then records the blind spot instead of hiding it.

## Limitations

- Synthetic traffic proves a rule's logic, not its performance on a real network. Run the same rules over real captures (e.g. in Dalton) before production.
- The rules are deliberately simple teaching rules. The known evasions show exactly where they break: slow brute force, short DNS labels, and beacons with a normal user agent need behavioral or flow-based detection, not signatures.
- No TLS content inspection: encrypted C2 would need JA3/JA4 or SNI rules.

## License

MIT
