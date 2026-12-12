# portdrift

**Read-only Linux packet-path & firewall exposure drift auditor.**

`portdrift` correlates live listening sockets (`ss`), kernel `nat` `PREROUTING` `DNAT` rules (`iptables-save` / `ip6tables-save`), running Docker port bindings (`docker inspect`), and declared host firewall policies (`ufw`) to surface services that are silently reachable across external interfaces despite a `default deny` firewall.

---

## Why `portdrift` Exists

1. **Docker NAT Bypasses Host Firewalls:** Publishing a container port (`-p 6379:6379`) injects `DNAT` rules into `nat PREROUTING` and routes traffic through the `FORWARD` chain, bypassing UFW `INPUT` rules completely.
2. **Unauthenticated-by-Default Services:** Self-hosted AI inference engines (Ollama `11434`), workflow runners (`n8n` `5678`), and datastores (Redis `6379`, Elasticsearch `9200`, PostgreSQL `5432`) often ship without authentication assuming a trusted local network.
3. **Hidden Bindings (`userland-proxy=false` & IPv6):** Disabling Docker's userland proxy removes the host socket from `ss`, while IPv4-only `DOCKER-USER` fixes leave `[::]` IPv6 bindings open. `portdrift` audits IPv4 and IPv6 independently and enumerates exposure from the union of `ss`, `nat` `DNAT`, and `docker inspect`.

---

## Key Features

- **Cross-Layer Packet-Path Correlation:** Evaluates `raw` → `nat PREROUTING` → `filter` (`DOCKER-USER` / `UFW`) across IPv4 and IPv6 instead of relying on naive `0.0.0.0` heuristics.
- **Empirical Reachability Verification (`--verify-bind`):** Probes the host's own active external interface IPs via a non-destructive TCP handshake to confirm whether traffic actually reaches the service.
- **Interface & VPN-Aware Remediation:** Detects active external NICs (skipping unplugged interfaces) and overlay VPN interfaces (`tailscale0`, `wg0`), recommending exact VPN IP binds, `127.0.0.1` loopback binds, or pre-DNAT `iptables -I DOCKER-USER 1 ... --ctorigdstport` rules.
- **Two Audit Modes:**
  - **Zero-Config Mode:** Flags unambiguous Docker/UFW policy contradictions (`DRIFT-001`), reachable unauthenticated-by-default services (`DRIFT-002`), and disabled `raw` table protections (`DRIFT-003`).
  - **Declared Intent Mode (`--intent`):** Validates live host exposure against a concise YAML network boundary contract (`examples/portdrift.yaml`).
- **SIEM-Ready Output (`--json` & `--jsonl`):** Emits full JSON reports (`--json`) or newline-delimited JSON events (`--jsonl`, silent when zero findings exist) for Wazuh, ELK, Splunk, Microsoft Sentinel, and QRadar.

---

## Installation & Quick Start

```bash
git clone [https://github.com/SalmanAhmed148/portdrift.git](https://github.com/SalmanAhmed148/portdrift.git)
cd portdrift
python3 -m venv .venv
source .venv/bin/activate
pip install -e .

# 1. Zero-config contradiction & high-risk service audit with live socket probe
sudo .venv/bin/portdrift audit --verify-bind

# 2. Audit against a declared boundary policy
sudo .venv/bin/portdrift audit --intent examples/portdrift.yaml

# 3. Emit full JSON report
sudo .venv/bin/portdrift audit --json

# 4. Stream one JSON event per finding for Wazuh / SIEM ingestion (silent if clean)
sudo .venv/bin/portdrift audit --verify-bind --jsonl >> /var/log/portdrift/portdrift.jsonl
```

---

## Example Output

```text
╭────────────────────────── portdrift v1.1.0 — Read-Only Exposure Audit ─────────────────────────╮
│ Host: prod-node-01 | UFW: active (deny) | Docker Backend: iptables                            │
│ Interfaces: lo (loopback: 127.0.0.1), wlp2s0 (external: 192.168.1.12), docker0 (172.17.0.1)   │
│ Candidates Evaluated: 31 | Findings: 2                                                        │
╰───────────────────────────────────────────────────────────────────────────────────────────────╯
[CRITICAL] DRIFT-001: Docker NAT bypasses active UFW deny on 16379/tcp (Redis In-Memory Store)
  Verdict:     CONFIRMED_REACHABLE
  Owner:       container:redis (redis:alpine)
  Bind:        0.0.0.0:16379/tcp (IPv4)
  Packet Path: wlp2s0 (IPv4) -> nat PREROUTING DNAT (0.0.0.0:16379 -> 172.17.0.2:6379) -> FORWARD chain (bypasses UFW INPUT) [EMPIRICAL PROBE: TCP handshake succeeded]
  Remediation:
    - Restrict container port to loopback: -p 127.0.0.1:16379:6379/tcp
    - Or block external ingress on wlp2s0: sudo iptables -I DOCKER-USER 1 -i wlp2s0 -p tcp -m conntrack --ctorigdstport 16379 -j DROP
```

---

## Wazuh & SIEM Integration

`portdrift audit --jsonl` outputs standard NDJSON events (one JSON object per finding line), making it natively compatible with Wazuh and other enterprise SIEMs without needing `jq` on endpoints.

### 1. Schedule Endpoint Audits & Configure Wazuh Agent

Append findings on a schedule (paired with `logrotate` `copytruncate`) and monitor the file in `/var/ossec/etc/ossec.conf`:

```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/log/portdrift/portdrift.jsonl</location>
</localfile>
```

### 2. Custom Wazuh Manager Rules (`integrations/wazuh/local_rules.xml`)

Copy `integrations/wazuh/local_rules.xml` into `/var/ossec/etc/rules/local_rules.xml` and restart `wazuh-manager`:

| Rule ID | Alert Level | Trigger Condition | MITRE ATT&CK |
| :--- | :--- | :--- | :--- |
| `100510` | `5` | Base rule matching `integration: "portdrift"` | — |
| `100513` | `14` | `CRITICAL` unauthenticated-by-default service reachable externally | `T1190` |
| `100512` | `12` | `DRIFT-002` high-risk service exposed on external interface | `T1190` |
| `100511` | `10` | `DRIFT-001` Docker NAT bypassing active UFW deny policy | `T1562.004` |
| `100514` | `8` | `DRIFT-INTENT` deviation from declared `portdrift.yaml` policy | — |

### 3. Other SIEM Platforms

- **ELK Stack:** Ingest `/var/log/portdrift/portdrift.jsonl` via Filebeat `filestream` with `ndjson.keys_under_root: true`.
- **Splunk:** Monitor `/var/log/portdrift/portdrift.jsonl` with `sourcetype = _json`.
- **Microsoft Sentinel:** Stream via Azure Monitor Agent (AMA) Custom JSON Logs (`DCR`).
- **IBM QRadar:** Forward over `rsyslog` TCP/TLS to a JSON DSM.

---

## Verdict Semantics & Security Guarantees

- **Strictly Read-Only:** All system commands pass through an explicit binary allowlist (`ip`, `ss`, `ufw`, `iptables-save`, `ip6tables-save`, `nft`, `docker`, `systemctl`). `portdrift` never modifies firewall rules or container configs.
- **Honest Host-Level Verdicts:**
  - `CONFIRMED_REACHABLE`: Local TCP connect to the host's external interface IP succeeded.
  - `EXTERNALLY_REACHABLE`: Kernel socket, NAT, and firewall state allow external ingress.
  - `PROBE_INCONCLUSIVE`: Active probe did not complete (e.g., hairpin NAT or upstream filtering)—never treated as safe.
  - `BLOCKED_BY_HOST_FIREWALL`: Dropped by local `DOCKER-USER` or `UFW` rules; always verify upstream cloud security groups and router NAT separately.

---

## Running Tests

```bash
pip install pytest
pytest -v
```