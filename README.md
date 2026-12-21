# opi-mcp — let Claude look after a home server, safely

An **MCP (Model Context Protocol) server** that gives Claude (Desktop, Claude Code, or any MCP
client) eyes and a few carefully limited hands on my Orange Pi 4 Pro home server: health,
containers, logs, systemd, the SOC lab (honeypot + IDS) and the k3s cluster.

Built with the official Python SDK (`mcp` 2.x, `MCPServer`).

## The interesting part: the safety model

| Risk | Control |
|---|---|
| Remote code execution through the AI | No shell tool at all. Each tool runs **one fixed program** with validated arguments (`subprocess` list form, regex-checked unit names, container names checked against `docker ps`). |
| Exposed network port | **stdio over SSH**: the client starts `ssh -T orangepi@pi ~/labs/mcp/run.sh`. No listening socket; SSH keys are the authentication. |
| Privilege | Runs as the unprivileged `orangepi` user, no sudo. |
| Destructive actions | Only 3 actions (restart container, start/stop the lab target, reload IDS rules). Marked `destructive_hint`, need `confirm=true` (default is a **preview**), container must be on `policy.json` allowlist — databases and the password manager are never on it. |
| Runaway agent | Rate limit: 5 actions per hour. |
| Accountability | Every action and preview is appended to `audit.log` with the SSH client IP; `audit_log` tool shows it. |
| Secret leakage via logs | Output scrubber removes API keys, bot tokens, `password=`/`token:` values and private keys before anything reaches the model. |

## Tools (18) and prompts (2)

Read-only: `system_status`, `list_containers`, `container_stats`, `container_logs`, `service_status`,
`failed_units`, `listening_ports`, `security_summary`, `ids_alerts`, `honeypot_sessions`,
`list_reports`, `read_report`, `detection_scorecard`, `k8s_status`, `audit_log`.
Guarded actions: `restart_container`, `lab_target`, `reload_ids_rules`.
Prompts: `daily_ops_review` (health + security morning check) and `investigate_ip` (SOC-style timeline, IOCs, ATT&CK).

## Install

```bash
# on the Pi
python3 -m venv ~/labs/mcp/venv && ~/labs/mcp/venv/bin/pip install "mcp>=2"
# copy opi_mcp.py, policy.json, run.sh to ~/labs/mcp/
```
Claude Desktop (`claude_desktop_config.json`), from a PC that has an SSH key for the Pi:
```json
{ "mcpServers": { "orangepi": { "command": "ssh", "args": ["-T", "orangepi@<pi-address>", "~/labs/mcp/run.sh"] } } }
```
Claude Code: `claude mcp add orangepi -- ssh -T orangepi@<pi-address> ~/labs/mcp/run.sh`

## Example

> **You:** run the daily ops review
> **Claude:** calls `system_status`, `list_containers`, `failed_units`, `security_summary(24)`, `ids_alerts` → table of what's healthy, two IDS alerts from the Kali box mapped to T1046/T1110, suggests restarting `uptime-kuma` (unhealthy), calls `restart_container(confirm=false)` to preview and waits for your OK.

Tested end-to-end with raw JSON-RPC over stdio (initialize → tools/list → tools/call): an attempt to
restart `nextcloud-db` is refused as not allowlisted, an allowlisted restart without `confirm` only
previews, and both are in the audit log.

Part of my Orange Pi home-lab portfolio: [SOC lab](https://github.com/mahimaransara/orangepi-soc-lab) ·
[DevOps platform](https://github.com/mahimaransara/orangepi-devops-platform).
