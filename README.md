# portdrift

**Read-only Linux packet-path, firewall & reverse-proxy exposure drift auditor.**

`portdrift` correlates live listening sockets (`ss`), kernel NAT/filter rules (`iptables-save`, `ip6tables-save`, and `nft -j list ruleset`), running Docker port bindings (`docker inspect`), host firewall policies (`ufw`), and Nginx reverse-proxy routes (`nginx -T`) to surface services silently exposed across external interfaces.

---

## Why `portdrift` Exists

1. **Docker NAT Bypasses Host Firewalls (`iptables` & `nftables`):** Publishing a container port (`-p 6379:6379`) injects `DNAT` rules into `nat PREROUTING` / `docker-bridges` and routes traffic through the `FORWARD` chain, bypassing UFW `INPUT` rules completely.
2. **Unauthenticated-by-Default Services:** Self-hosted AI inference engines (Ollama `11434`), workflow runners (`n8n` `5678`), and datastores (Redis `6379`, Elasticsearch `9200`, PostgreSQL `5432`) often ship without authentication assuming a trusted local network.
3. **Hidden Bindings (`userland-proxy=false`, IPv6 & L7 Reverse Proxies):** Disabling Docker's userland proxy hides host sockets from `ss`, IPv4-only rules leave `[::]` open, and Nginx virtual hosts on port `443` frequently proxy `/metrics`, `/admin`, or `/mcp` without authentication or IP ACLs.

---

## Key Features

- **Cross-Layer L3/L4 Correlation (`iptables` + `nftables`):** Evaluates `raw` → `nat PREROUTING` → `filter` (`DOCKER-USER`, `inet` forward chains, and `UFW`) across IPv4 and IPv6.
- **L7 Nginx Reverse-Proxy Route Drift (`DRIFT-004`):** Parses `nginx -T` to flag external virtual hosts proxying sensitive endpoints (`/metrics`, `/admin`, `/mcp`, `/ollama`, `/actuator`) or high-risk internal ports without `auth_basic`, `auth_request`, or `deny all` IP ACLs.
- **Empirical Reachability Verification (`--verify-bind`):** Probes the host's active external interface IPs via a non-destructive TCP handshake to confirm real reachability.
- **Interface & VPN-Aware Remediation:** Skips unplugged NICs, detects overlay VPN interfaces (`tailscale0`, `wg0`), and outputs exact loopback, VPN, `DOCKER-USER`, or `nftables` `ct original proto-dst` remediation commands.
- **Two Audit Modes:**
  - **Zero-Config Mode:** Flags Docker/UFW policy contradictions (`DRIFT-001`), reachable unauthenticated-by-default services (`DRIFT-002`), disabled `raw` table protections (`DRIFT-003`), and unauthenticated Nginx reverse-proxy routes (`DRIFT-004`).
  - **Declared Intent Mode (`--intent`):** Validates live host exposure against a concise YAML network boundary contract (`examples/portdrift.yaml`).
- **SIEM-Ready Output (`--json` & `--jsonl`):** Emits full JSON reports (`--json`) or newline-delimited JSON events (`--jsonl`, silent when clean) for Wazuh, ELK, Splunk, Microsoft Sentinel, and QRadar.

---

## Installation & Quick Start

### Option A: Standalone Linux Binary (Zero Python Dependencies)

Download the prebuilt `portdrift-linux-amd64` executable and verify its checksum from [GitHub Releases](https://github.com/SalmanAhmed148/portdrift/releases):

```bash
curl -LO [https://github.com/SalmanAhmed148/portdrift/releases/latest/download/portdrift-linux-amd64](https://github.com/SalmanAhmed148/portdrift/releases/latest/download/portdrift-linux-amd64)
curl -LO [https://github.com/SalmanAhmed148/portdrift/releases/latest/download/SHA256SUMS.txt](https://github.com/SalmanAhmed148/portdrift/releases/latest/download/SHA256SUMS.txt)
sha256sum -c SHA256SUMS.txt
sudo install -m 0755 portdrift-linux-amd64 /usr/local/bin/portdrift

sudo portdrift audit --verify-bind
```

### Option B: From Source (Python 3.11+)

```bash
git clone [https://github.com/SalmanAhmed148/portdrift.git](https://github.com/SalmanAhmed148/portdrift.git)
cd portdrift
python3 -m venv .venv
source .venv/bin/activate
pip install -e .

# 1. Full L3/L4 + L7 audit with live reachability probe
sudo .venv/bin/portdrift audit --verify-bind

# 2. Audit against a declared boundary policy
sudo .venv/bin/portdrift audit --intent examples/portdrift.yaml

# 3. Stream NDJSON events for Wazuh / SIEM ingestion (silent if clean)
sudo .venv/bin/portdrift audit --verify-bind --jsonl >> /var/log/portdrift/portdrift.jsonl
```

---

## Automated Deployment (`systemd` + Wazuh + SIEM)

### 1. Install `systemd` Timer & `logrotate`

```bash
sudo cp deploy/systemd/portdrift.service deploy/systemd/portdrift.timer /etc/systemd/system/
sudo cp deploy/logrotate/portdrift /etc/logrotate.d/portdrift
sudo systemctl daemon-reload
sudo systemctl enable --now portdrift.timer
```

### 2. Configure Wazuh Agent & Manager Rules

Monitor `/var/log/portdrift/portdrift.jsonl` inside `/var/ossec/etc/ossec.conf`:

```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/log/portdrift/portdrift.jsonl</location>
</localfile>
```

Copy `integrations/wazuh/local_rules.xml` into `/var/ossec/etc/rules/local_rules.xml` on the Wazuh Manager and restart `wazuh-manager`:

| Rule ID | Alert Level | Trigger Condition | MITRE ATT&CK |
| :--- | :--- | :--- | :--- |
| `100510` | `5` | Base rule matching `integration: "portdrift"` | — |
| `100513` | `14` | `CRITICAL` unauthenticated-by-default service or route reachable externally | `T1190` |
| `100512` | `12` | `DRIFT-002` high-risk service exposed on external interface | `T1190` |
| `100515` | `11` | `DRIFT-004` Nginx reverse-proxy exposes unauthenticated internal route | `T1190` |
| `100511` | `10` | `DRIFT-001` Docker NAT bypassing active UFW deny policy | `T1562.004` |
| `100514` | `8` | `DRIFT-INTENT` deviation from declared `portdrift.yaml` policy | — |

### 3. Other SIEM Platforms

- **ELK Stack:** Ingest `/var/log/portdrift/portdrift.jsonl` via Filebeat `filestream` with `ndjson.keys_under_root: true`.
- **Splunk:** Monitor `/var/log/portdrift/portdrift.jsonl` with `sourcetype = _json`.
- **Microsoft Sentinel:** Stream via Azure Monitor Agent (AMA) Custom JSON Logs (`DCR`).
- **IBM QRadar:** Forward over `rsyslog` TCP/TLS to a JSON DSM.

---

## Verdict Semantics & Security Guarantees

- **Strictly Read-Only:** All system commands pass through an explicit binary allowlist (`ip`, `ss`, `ufw`, `iptables-save`, `ip6tables-save`, `nft`, `docker`, `systemctl`, `nginx`). `portdrift` never modifies firewall rules, container configs, or web server configs.
- **Honest Host-Level Verdicts:**
  - `CONFIRMED_REACHABLE`: Local TCP connect to the host's external interface IP succeeded.
  - `EXTERNALLY_REACHABLE`: Kernel socket, NAT, and firewall state allow external ingress.
  - `PROBE_INCONCLUSIVE`: Active probe did not complete (e.g., hairpin NAT or upstream filtering)—never treated as safe.
  - `BLOCKED_BY_HOST_FIREWALL`: Dropped by local `DOCKER-USER`, `nftables` forward guard, or `UFW` rules; always verify upstream cloud security groups and router NAT separately.

---

## Running Tests

```bash
pip install pytest
pytest -v
```