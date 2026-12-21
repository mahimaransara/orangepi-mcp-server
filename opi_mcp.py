#!/usr/bin/env python3
"""opi-mcp: an MCP server that lets Claude look after the Orange Pi home server, safely.

Transport: stdio, started over SSH by the MCP client, so no port is opened and SSH keys
are the authentication:  ssh -T orangepi@<pi> ~/labs/mcp/run.sh

Safety model
  * Runs as the unprivileged 'orangepi' user (no sudo).
  * No shell, no free-form commands: every tool runs one fixed program with checked args.
  * Read-only tools are marked read_only_hint; the few actions are destructive_hint,
    need confirm=true, are limited to an allowlist (policy.json), rate-limited, and
    every call is written to audit.log.
  * Secrets (tokens, keys, passwords) are scrubbed from everything returned.
"""
import datetime as dt, json, os, re, shutil, subprocess, sys, time
from pathlib import Path

from mcp.server import MCPServer
from mcp.types import ToolAnnotations

HOME = Path(os.environ.get("OPI_HOME", "/home/orangepi"))
LAB = HOME / "labs" / "seclab"
BASE = Path(__file__).resolve().parent
AUDIT = BASE / "audit.log"
POLICY = json.loads((BASE / "policy.json").read_text()) if (BASE / "policy.json").exists() else {}
RESTARTABLE = set(POLICY.get("restartable", []))
MAX_ACTIONS_PER_HOUR = int(POLICY.get("max_actions_per_hour", 5))
sys.path.insert(0, str(LAB))

RO = ToolAnnotations(read_only_hint=True, destructive_hint=False, open_world_hint=False)
ACT = ToolAnnotations(read_only_hint=False, destructive_hint=True, idempotent_hint=False, open_world_hint=False)

SECRET_RES = [
    (re.compile(r"sk-ant-[A-Za-z0-9_\-]{10,}"), "sk-ant-[REDACTED]"),
    (re.compile(r"\b\d{8,10}:[A-Za-z0-9_\-]{30,}\b"), "[REDACTED-BOT-TOKEN]"),
    (re.compile(r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|authorization|bearer)(\s*[=:]\s*|\s+)(\S+)"),
     r"\1\2[REDACTED]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"), "[REDACTED-PRIVATE-KEY]"),
]


def scrub(text: str) -> str:
    for rx, rep in SECRET_RES:
        text = rx.sub(rep, text)
    return text


def audit(tool: str, args: dict, outcome: str):
    rec = {"ts": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "tool": tool,
           "args": args, "outcome": outcome, "client": os.environ.get("SSH_CLIENT", "local").split(" ")[0]}
    with open(AUDIT, "a") as f:
        f.write(json.dumps(rec) + "\n")


def run(cmd: list[str], timeout: int = 20) -> str:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return scrub((p.stdout + (("\n[stderr] " + p.stderr) if p.returncode and p.stderr else "")).strip())
    except FileNotFoundError:
        return f"{cmd[0]}: not installed"
    except subprocess.TimeoutExpired:
        return f"{cmd[0]}: timed out after {timeout}s"


def containers() -> list[dict]:
    out = run(["docker", "ps", "-a", "--format", "{{json .}}"])
    rows = []
    for line in out.splitlines():
        try:
            j = json.loads(line)
            rows.append({"name": j["Names"], "image": j["Image"], "state": j["State"], "status": j["Status"],
                         "ports": j.get("Ports", "")[:120]})
        except (ValueError, KeyError):
            pass
    return rows


def actions_last_hour() -> int:
    if not AUDIT.exists():
        return 0
    cutoff = time.time() - 3600
    n = 0
    for line in AUDIT.read_text().splitlines()[-500:]:
        try:
            r = json.loads(line)
            if r["outcome"].startswith("done") and dt.datetime.fromisoformat(r["ts"]).timestamp() > cutoff:
                n += 1
        except (ValueError, KeyError):
            pass
    return n


mcp = MCPServer(
    name="opi-homelab",
    title="Orange Pi home-lab operator",
    instructions=(
        "Tools to observe and lightly operate an Orange Pi 4 Pro home server (Debian 12, Docker: Nextcloud, "
        "Immich, Jellyfin, AdGuard, Vaultwarden...; SOC lab: Cowrie honeypot + Suricata IDS). Start with "
        "system_status and list_containers. Investigate with logs and security tools before proposing an "
        "action. Actions need confirm=true, only work on allowlisted containers, and are audited; first "
        "call them with confirm=false to preview, and tell the user what you will do and why."),
)


# ----------------------------- health -----------------------------
@mcp.tool(annotations=RO)
def system_status() -> dict:
    """CPU temperature, load, RAM/swap, disks, uptime of the Orange Pi."""
    temp = None
    try:
        temp = int(Path("/sys/class/thermal/thermal_zone0/temp").read_text()) / 1000
    except OSError:
        pass
    mem = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        k, v = line.split(":")
        if k in ("MemTotal", "MemAvailable", "SwapTotal", "SwapFree"):
            mem[k] = int(v.split()[0]) // 1024
    disks = {}
    for mnt in ["/"] + [str(p) for p in Path("/srv").glob("dev-disk-by-*")]:
        try:
            u = shutil.disk_usage(mnt)
            disks["nvme" if mnt != "/" else "emmc_root"] = {"used_pct": round(100 * u.used / u.total, 1),
                                                           "free_gb": round(u.free / 1e9, 1)}
        except OSError:
            pass
    return {"cpu_temp_c": temp, "load_1_5_15": os.getloadavg(),
            "ram_mb": {"total": mem.get("MemTotal"), "available": mem.get("MemAvailable")},
            "swap_used_mb": (mem.get("SwapTotal", 0) - mem.get("SwapFree", 0)),
            "disks": disks, "uptime": run(["uptime", "-p"])}


@mcp.tool(annotations=RO)
def list_containers() -> list[dict]:
    """All Docker containers with state, health and published ports."""
    return containers()


@mcp.tool(annotations=RO)
def container_stats() -> str:
    """Live CPU and memory use of every running container."""
    return run(["docker", "stats", "--no-stream", "--format",
                "table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.MemPerc}}"], timeout=30)


@mcp.tool(annotations=RO)
def container_logs(name: str, lines: int = 80, since_minutes: int | None = None) -> str:
    """Recent logs of one container (max 300 lines). Secrets are redacted."""
    names = {c["name"] for c in containers()}
    if name not in names:
        return f"Unknown container '{name}'. Known: {', '.join(sorted(names))}"
    cmd = ["docker", "logs", "--tail", str(max(1, min(lines, 300)))]
    if since_minutes:
        cmd += ["--since", f"{int(since_minutes)}m"]
    p = subprocess.run(cmd + [name], capture_output=True, text=True, timeout=20)
    return scrub((p.stdout + p.stderr)[-20000:])


@mcp.tool(annotations=RO)
def service_status(unit: str) -> str:
    """State of a systemd unit, e.g. 'opi-bot', 'tailscaled', 'docker', 'smbd'."""
    if not re.fullmatch(r"[A-Za-z0-9@._\-]{1,80}", unit):
        return "bad unit name"
    return run(["systemctl", "show", unit, "--no-pager", "-p",
                "Id,ActiveState,SubState,Result,ActiveEnterTimestamp,NRestarts,MemoryCurrent"])


@mcp.tool(annotations=RO)
def failed_units() -> str:
    """systemd units that are in the failed state."""
    return run(["systemctl", "--failed", "--no-legend", "--no-pager"]) or "none"


@mcp.tool(annotations=RO)
def listening_ports() -> str:
    """TCP ports the server listens on (attack surface)."""
    return run(["ss", "-tlnH"])


# ----------------------------- security (SOC lab) -----------------------------
@mcp.tool(annotations=RO)
def security_summary(hours: int = 24) -> dict:
    """Facts from the Cowrie honeypot + Suricata IDS for the last N hours: attackers, credentials tried,
    commands run, top IDS signatures and the MITRE ATT&CK techniques seen. No AI cost."""
    import threat_report
    return threat_report.collect(max(1, min(hours, 24 * 14)))


@mcp.tool(annotations=RO)
def ids_alerts(limit: int = 25, max_severity: int = 3, src_ip: str | None = None,
               include_outbound: bool = False) -> list[dict]:
    """Newest Suricata alerts (severity 1 = highest). Optional filter by source IP.
    Alerts caused by the Pi's own outbound traffic are hidden unless include_outbound=true."""
    import threat_report
    me = set() if include_outbound else threat_report.own_ips()
    files = sorted(LAB.glob("suricata/log/eve*.json"))[-2:]
    since = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=2)
    out = []
    for e in threat_report.read_jsonl(files, since):
        a = e.get("alert")
        if e.get("event_type") != "alert" or a.get("severity", 3) > max_severity:
            continue
        if (src_ip and e.get("src_ip") != src_ip) or e.get("src_ip") in me:
            continue
        out.append({"time": e["timestamp"], "src": f"{e.get('src_ip')}:{e.get('src_port')}",
                    "dst": f"{e.get('dest_ip')}:{e.get('dest_port')}", "proto": e.get("proto"),
                    "sid": a.get("signature_id"), "signature": a.get("signature"), "severity": a.get("severity"),
                    "category": a.get("category")})
    return out[-max(1, min(limit, 200)):]


@mcp.tool(annotations=RO)
def honeypot_sessions(hours: int = 24, limit: int = 20) -> list[dict]:
    """Cowrie sessions: who connected, which logins worked, and every command they typed."""
    import threat_report
    since = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=hours)
    s = {}
    for e in threat_report.read_jsonl(sorted(LAB.glob("cowrie/log/cowrie.json*")), since):
        r = s.setdefault(e.get("session"), {"session": e.get("session"), "src_ip": e.get("src_ip"),
                                            "protocol": e.get("protocol"), "start": e["timestamp"],
                                            "logins": [], "commands": [], "downloads": []})
        ev = e.get("eventid", "")
        if ev.startswith("cowrie.login"):
            r["logins"].append(f"{'OK' if ev.endswith('success') else 'fail'} {e.get('username')}/{e.get('password')}")
        elif ev == "cowrie.command.input":
            r["commands"].append(e.get("input", "")[:200])
        elif ev == "cowrie.session.file_download":
            r["downloads"].append({"url": e.get("url"), "sha256": e.get("shasum")})
    return list(s.values())[-max(1, min(limit, 100)):]


@mcp.tool(annotations=RO)
def list_reports() -> list[str]:
    """Saved threat reports and detection scorecards (newest last)."""
    return sorted(p.name for p in (LAB / "reports").glob("*.md"))


@mcp.tool(annotations=RO)
def read_report(name: str) -> str:
    """Read one saved report by file name (from list_reports)."""
    p = (LAB / "reports" / name).resolve()
    if p.parent != (LAB / "reports").resolve() or not p.is_file():
        return "not found"
    return p.read_text()[:60000]


@mcp.tool(annotations=RO)
def detection_scorecard(attacker_ip: str, minutes: int = 120) -> str:
    """After a Kali red-team run: which attacks Suricata/Cowrie detected, as a Markdown table."""
    if not re.fullmatch(r"[0-9a-fA-F:.]{3,45}", attacker_ip):
        return "bad IP"
    return run([sys.executable, str(LAB / "scorecard.py"), "--attacker", attacker_ip,
                "--minutes", str(max(5, min(minutes, 1440)))], timeout=60)


# ----------------------------- DevOps lab -----------------------------
@mcp.tool(annotations=RO)
def k8s_status() -> str:
    """k3s nodes and pods (if the DevOps lab is installed)."""
    if not shutil.which("kubectl"):
        return "k3s/kubectl not installed yet"
    kc = HOME / ".kube" / "config"   # copied there by install-k3s-runner.sh (mode 600)
    return run(["kubectl", "--kubeconfig", str(kc), "get", "nodes,pods,svc", "-A", "-o", "wide"], timeout=30)


# ----------------------------- guarded actions -----------------------------
def _guard(tool: str, args: dict, confirm: bool, preview: str):
    if not confirm:
        audit(tool, args, "preview")
        return f"PREVIEW (nothing done): {preview}. Call again with confirm=true to do it."
    if actions_last_hour() >= MAX_ACTIONS_PER_HOUR:
        audit(tool, args, "refused: rate limit")
        return f"Refused: already {MAX_ACTIONS_PER_HOUR} actions in the last hour."
    return None


@mcp.tool(annotations=ACT)
def restart_container(name: str, reason: str, confirm: bool = False) -> str:
    """Restart one allowlisted container (see policy.json; databases and Vaultwarden are never on it).
    Always give a reason. confirm=false only previews."""
    args = {"name": name, "reason": reason[:200]}
    if name not in RESTARTABLE:
        audit("restart_container", args, "refused: not allowlisted")
        return f"Refused: '{name}' is not allowlisted. Allowed: {', '.join(sorted(RESTARTABLE)) or 'none'}"
    g = _guard("restart_container", args, confirm, f"docker restart {name}")
    if g:
        return g
    out = run(["docker", "restart", name], timeout=90)
    audit("restart_container", args, f"done: {out[:80]}")
    time.sleep(3)
    st = next((c for c in containers() if c["name"] == name), {})
    return f"Restarted {name}. Now: {st.get('status', '?')}"


@mcp.tool(annotations=ACT)
def lab_target(state: str, confirm: bool = False) -> str:
    """Start or stop the deliberately vulnerable Juice Shop target used in red-team sessions.
    state = 'start' or 'stop'. It should only run while you are attacking it from Kali."""
    if state not in ("start", "stop"):
        return "state must be start or stop"
    g = _guard("lab_target", {"state": state}, confirm, f"{state} juiceshop")
    if g:
        return g
    cmd = (["docker", "compose", "--profile", "lab", "up", "-d", "juiceshop"] if state == "start"
           else ["docker", "compose", "stop", "juiceshop"])
    p = subprocess.run(cmd, cwd=LAB, capture_output=True, text=True, timeout=300)
    audit("lab_target", {"state": state}, f"done: rc={p.returncode}")
    return scrub((p.stdout + p.stderr)[-2000:]) or "ok"


@mcp.tool(annotations=ACT)
def reload_ids_rules(confirm: bool = False) -> str:
    """Reload Suricata rules live (after editing local.rules) without restarting the sensor."""
    g = _guard("reload_ids_rules", {}, confirm, "send SIGUSR2 to suricata (live rule reload)")
    if g:
        return g
    out = run(["docker", "kill", "-s", "USR2", "suricata"])
    audit("reload_ids_rules", {}, f"done: {out[:60]}")
    return "Rule reload requested. Check container_logs('suricata') in ~30 s for 'rule reload complete'."


@mcp.tool(annotations=RO)
def audit_log(limit: int = 30) -> list[dict]:
    """The last actions requested through this server (who, what, outcome)."""
    if not AUDIT.exists():
        return []
    return [json.loads(l) for l in AUDIT.read_text().splitlines()[-max(1, min(limit, 200)):]]


# ----------------------------- prompts -----------------------------
@mcp.prompt()
def daily_ops_review() -> str:
    """A morning check of the home server: health, failures, security, one recommendation."""
    return ("Do a daily operations review of my Orange Pi. 1) system_status, list_containers, failed_units. "
            "2) security_summary for 24 h and the newest ids_alerts. 3) Report in a short table: what is "
            "healthy, what is not, and any attack worth my attention (map to MITRE ATT&CK). 4) Suggest at "
            "most one action; preview it with confirm=false and wait for my OK before confirming.")


@mcp.prompt()
def investigate_ip(ip: str) -> str:
    """SOC-style investigation of one source IP across IDS and honeypot data."""
    return (f"Investigate {ip}: use ids_alerts(src_ip='{ip}'), honeypot_sessions and security_summary. Build a "
            "timeline, classify it (scanner / brute-forcer / intruder / lab red team), list IOCs and MITRE "
            "techniques, and recommend containment I can do on a home server.")


if __name__ == "__main__":
    mcp.run()  # stdio
