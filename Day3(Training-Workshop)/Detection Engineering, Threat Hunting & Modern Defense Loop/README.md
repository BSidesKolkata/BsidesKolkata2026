# Bsides Kolkata 2026 Day3 Training & Workshop

## Practical Threat Hunting & Detection Engineering
### "From Intel to Alert: Detect, Hunt, Repeat"

A self-contained, hands-on lab for hunting and detecting modern attacks
using the Elastic Stack, YARA, Suricata, Sigma, and osquery.


### Scenarios Included

| Scenario | Attack Method | Source |
|---|---|---|
| ClickFix / ROMULUS | Social-engineered execution (fake CAPTCHA → Win+R) | Forescout / Chamindu Pushpika, Oct 2026 |
| SideCopy / APT36 | Spearphish loader chain (LNK→mshta→RAT) | Seqrite Labs, Apr 2024 |
| ARTEX / VAPOR PANDA | Agentic web-tier intrusion + BLOODALCHEMY | MMD-0072-2026 / CrowdStrike, Oct 2026 |
| Shadow Copy (T1490) | Ransomware preparation (LOLBin chain) | MITRE ATT&CK |
| Device-Code Phishing | OAuth token theft → rogue Entra device | Huntress, Dec 2026 |

All telemetry is synthetically generated using published indicators of
compromise. No live malware is included or executed.

### Prerequisites

* 6 GB free RAM, 10 GB disk, Docker Desktop (Windows) or Docker Engine (Linux)
* ~10 minutes for the first run (Docker image pulls)

