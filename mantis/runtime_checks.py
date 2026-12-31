"""Read-only runtime configuration checks for a running container (CIS Docker Benchmark section 5)."""

from __future__ import annotations

import hashlib
import re
from typing import Any

from mantis.models import Finding, Severity

SCANNER = "runtime-check"

SENSITIVE_PATHS = ("/", "/boot", "/dev", "/etc", "/lib", "/proc", "/sys", "/usr", "/var/run", "/run")
DOCKER_SOCKETS = ("/var/run/docker.sock", "/run/docker.sock", "/var/run/docker.sock/")
DANGEROUS_CAPS = {
    "SYS_ADMIN": Severity.HIGH,
    "NET_ADMIN": Severity.MEDIUM,
    "SYS_PTRACE": Severity.MEDIUM,
    "SYS_MODULE": Severity.HIGH,
    "SYS_RAWIO": Severity.HIGH,
    "SYS_BOOT": Severity.MEDIUM,
    "DAC_READ_SEARCH": Severity.MEDIUM,
    "DAC_OVERRIDE": Severity.LOW,
    "NET_RAW": Severity.LOW,
    "ALL": Severity.HIGH,
}
SECRET_NAME_RE = re.compile(
    r"(PASS(WORD|WD)?|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CREDENTIAL|AUTH|PWD|SESSION_KEY|SIGNING)",
    re.I,
)
NON_SECRET_NAMES = {"PATH", "SSL_CERT_FILE", "GPG_KEY", "PYTHON_VERSION", "NODE_VERSION", "DEBIAN_FRONTEND"}


def _finding(rule: str, cis: str, title: str, severity: Severity, description: str,
             remediation: str, evidence: str, container: str) -> Finding:
    digest = hashlib.sha1(f"{rule}|{container}|{evidence}".encode()).hexdigest()[:10]
    return Finding(
        id=f"runtime-{rule.lower()}-{digest}",
        scanner=SCANNER,
        scanners=[SCANNER],
        rule_id=f"CIS-{cis}",
        title=title,
        severity=severity,
        category="Container Runtime Configuration",
        description=description,
        location=f"container {container}",
        cve_or_cwe=f"CIS Docker Benchmark {cis}",
        remediation=remediation,
        evidence=evidence,
        layer="runtime",
        cis_control=cis,
    )


def _norm_cap(cap: str) -> str:
    cap = cap.upper()
    return cap[4:] if cap.startswith("CAP_") else cap


def _sensitive_mount(source: str, destination: str) -> bool:
    src = (source or "").rstrip("/") or "/"
    if src in {p.rstrip("/") or "/" for p in SENSITIVE_PATHS}:
        return True
    # A parent of a sensitive directory, such as /var, exposes /var/run.
    return any(p != "/" and p.startswith(src + "/") for p in SENSITIVE_PATHS)


def evaluate_runtime(inspect: dict[str, Any], container: str) -> list[Finding]:
    """Evaluate docker inspect JSON. Reads configuration only; never inspects env values."""
    findings: list[Finding] = []
    config = inspect.get("Config") or {}
    host = inspect.get("HostConfig") or {}
    add = lambda *a: findings.append(_finding(*a, container=container))

    user = str(config.get("User") or "").strip()
    if user in ("", "root", "0", "0:0") or user.split(":")[0] == "0":
        add("RUNTIME-ROOT-USER", "4.1", "Container runs as root", Severity.HIGH,
            "The container process runs as the root user, so a breakout or file write inside the container has root privileges.",
            "Set a non-root USER in the image or start the container with --user <uid>:<gid>.",
            f"Config.User: {user or '(empty, defaults to root)'}")

    if host.get("Privileged"):
        add("RUNTIME-PRIVILEGED", "5.4", "Container runs in privileged mode", Severity.CRITICAL,
            "Privileged mode disables most isolation and grants the container nearly all host capabilities.",
            "Remove --privileged and grant only the specific capabilities the workload needs.",
            "HostConfig.Privileged: true")

    caps = [_norm_cap(c) for c in (host.get("CapAdd") or [])]
    risky = [c for c in caps if c in DANGEROUS_CAPS]
    if risky:
        sev = min((DANGEROUS_CAPS[c] for c in risky), key=lambda s: ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].index(s.value))
        add("RUNTIME-CAP-ADD", "5.3", "Additional Linux capabilities granted: " + ", ".join(risky), sev,
            "Added capabilities widen what the container can do to the host kernel or network.",
            "Drop all capabilities (--cap-drop ALL) and add back only those strictly required.",
            "HostConfig.CapAdd: " + ", ".join(caps))

    mounts = inspect.get("Mounts") or []
    sources = [(m.get("Source", ""), m.get("Destination", ""), bool(m.get("RW", True))) for m in mounts if m.get("Type") in ("bind", None)]
    for b in host.get("Binds") or []:
        parts = str(b).split(":")
        if len(parts) >= 2 and not any(s == parts[0] for s, _, _ in sources):
            sources.append((parts[0], parts[1], not (len(parts) > 2 and "ro" in parts[2].split(","))))

    sock = [s for s, d, _ in sources if s.rstrip("/") in {p.rstrip("/") for p in DOCKER_SOCKETS} or d.rstrip("/").endswith("docker.sock")]
    if sock:
        add("RUNTIME-DOCKER-SOCK", "5.31", "Docker socket mounted into container", Severity.CRITICAL,
            "Access to the Docker socket lets a container control the Docker daemon, which is equivalent to root on the host.",
            "Remove the Docker socket mount, or use a restricted socket proxy if automation requires it.",
            "Mount source: " + ", ".join(sock))

    sensitive = [(s, d, rw) for s, d, rw in sources if s not in sock and _sensitive_mount(s, d)]
    if sensitive:
        writable = any(rw for _, _, rw in sensitive)
        add("RUNTIME-SENSITIVE-MOUNT", "5.5", "Sensitive host path mounted into container",
            Severity.HIGH if writable else Severity.MEDIUM,
            "Mounting host system directories exposes host configuration or runtime state to the container.",
            "Remove the bind mount, or mount only the specific subdirectory required, read-only.",
            "; ".join(f"{s} -> {d} ({'rw' if rw else 'ro'})" for s, d, rw in sensitive))

    net = str(host.get("NetworkMode") or "")
    if net == "host":
        add("RUNTIME-HOST-NETWORK", "5.9", "Container shares the host network namespace", Severity.HIGH,
            "Host networking removes network isolation and exposes host interfaces and localhost services.",
            "Use a bridge or user-defined network instead of --network host.", "HostConfig.NetworkMode: host")
    if str(host.get("PidMode") or "") == "host":
        add("RUNTIME-HOST-PID", "5.15", "Container shares the host PID namespace", Severity.HIGH,
            "Sharing the host PID namespace lets the container see and signal host processes.",
            "Remove --pid host.", "HostConfig.PidMode: host")
    ipc = str(host.get("IpcMode") or "")
    if ipc == "host":
        add("RUNTIME-HOST-IPC", "5.16", "Container shares the host IPC namespace", Severity.MEDIUM,
            "Sharing host IPC exposes shared memory segments of host processes.",
            "Remove --ipc host.", "HostConfig.IpcMode: host")

    missing = []
    if not host.get("Memory"):
        missing.append("memory")
    if not (host.get("NanoCpus") or (host.get("CpuQuota") or 0) > 0):
        missing.append("CPU")
    if not host.get("PidsLimit") or (host.get("PidsLimit") or 0) <= 0:
        missing.append("PIDs")
    if missing:
        cis = {"memory": "5.10", "CPU": "5.11", "PIDs": "5.28"}
        add("RUNTIME-NO-LIMITS", "/".join(cis[m] for m in missing),
            "No " + ", ".join(missing) + " limit" + ("s" if len(missing) > 1 else "") + " configured",
            Severity.MEDIUM if len(missing) == 3 else Severity.LOW,
            "Without resource limits one container can exhaust host resources and affect other workloads.",
            "Set limits, for example --memory 512m, --cpus 1, and --pids-limit 200.",
            f"Memory: {host.get('Memory') or 0}, NanoCpus: {host.get('NanoCpus') or 0}, CpuQuota: {host.get('CpuQuota') or 0}, PidsLimit: {host.get('PidsLimit')}")

    if not host.get("ReadonlyRootfs"):
        add("RUNTIME-WRITABLE-ROOTFS", "5.12", "Root filesystem is writable", Severity.LOW,
            "A writable root filesystem lets an attacker persist tools or modify binaries inside the container.",
            "Run with --read-only and mount writable volumes only where needed.",
            "HostConfig.ReadonlyRootfs: false")

    sec_opts = [str(o) for o in (host.get("SecurityOpt") or [])]
    lowered = [o.lower().replace("=", ":") for o in sec_opts]
    if not any(o.startswith("no-new-privileges") and o.endswith("true") for o in lowered):
        add("RUNTIME-NO-NEW-PRIVILEGES", "5.25", "no-new-privileges is not set", Severity.LOW,
            "Processes can gain extra privileges through setuid binaries or file capabilities.",
            "Start the container with --security-opt no-new-privileges:true.",
            "HostConfig.SecurityOpt: " + (", ".join(sec_opts) or "(none)"))
    if any(o.startswith("seccomp") and "unconfined" in o for o in lowered):
        add("RUNTIME-SECCOMP-UNCONFINED", "5.21", "Seccomp profile is unconfined", Severity.MEDIUM,
            "Disabling seccomp allows every system call, increasing the kernel attack surface.",
            "Remove --security-opt seccomp=unconfined so the default seccomp profile applies.",
            "SecurityOpt: seccomp=unconfined")
    if any(o.startswith("apparmor") and "unconfined" in o for o in lowered):
        add("RUNTIME-APPARMOR-UNCONFINED", "5.1", "AppArmor profile is unconfined", Severity.MEDIUM,
            "Disabling AppArmor removes mandatory access controls on the container.",
            "Remove --security-opt apparmor=unconfined so docker-default or a custom profile applies.",
            "SecurityOpt: apparmor=unconfined")

    exposed = []
    for port, bindings in ((host.get("PortBindings") or {}) or {}).items():
        for b in bindings or []:
            ip = (b or {}).get("HostIp") or ""
            if ip in ("", "0.0.0.0", "::"):
                exposed.append(f"{ip or '0.0.0.0'}:{b.get('HostPort')} -> {port}")
    if exposed:
        add("RUNTIME-PORTS-ALL-INTERFACES", "5.13", "Ports published on all network interfaces", Severity.MEDIUM,
            "Binding to 0.0.0.0 exposes the service on every host interface, including public ones.",
            "Bind published ports to a specific interface, for example -p 127.0.0.1:8080:80.",
            "; ".join(exposed))

    names = []
    for entry in config.get("Env") or []:
        name = str(entry).split("=", 1)[0]
        if name in NON_SECRET_NAMES:
            continue
        if SECRET_NAME_RE.search(name):
            names.append(name)
    if names:
        add("RUNTIME-SECRET-ENV", "4.10", "Environment variables look like secrets: " + ", ".join(names), Severity.MEDIUM,
            "Secrets passed as environment variables are visible in docker inspect and to any process in the container. Only variable names are reported.",
            "Provide secrets through Docker secrets or mounted files instead of environment variables, and rotate any exposed values.",
            "Variable names: " + ", ".join(names))

    restart = (host.get("RestartPolicy") or {}).get("Name") or "no"
    if restart == "always":
        add("RUNTIME-RESTART-ALWAYS", "5.14", "Restart policy is 'always'", Severity.LOW,
            "An always-restarting container restarts even after manual stops and can mask crash loops.",
            "Use --restart on-failure:<n> with a bounded retry count where appropriate.",
            "HostConfig.RestartPolicy.Name: always")

    return findings


def summarize_inspect(inspect: dict[str, Any]) -> str:
    """Human-readable inspect summary for Live Commands, with environment values omitted."""
    config = inspect.get("Config") or {}
    host = inspect.get("HostConfig") or {}
    state = inspect.get("State") or {}
    lines = [
        f"Container: {str(inspect.get('Name', '')).lstrip('/')} ({str(inspect.get('Id', ''))[:12]})",
        f"Image: {config.get('Image')} ({str(inspect.get('Image', ''))[:19]})",
        f"Status: {state.get('Status')}",
        f"User: {config.get('User') or '(root)'}",
        f"Privileged: {bool(host.get('Privileged'))}",
        f"CapAdd: {', '.join(host.get('CapAdd') or []) or '(none)'}",
        f"SecurityOpt: {', '.join(host.get('SecurityOpt') or []) or '(none)'}",
        f"NetworkMode: {host.get('NetworkMode')} | PidMode: {host.get('PidMode') or 'private'} | IpcMode: {host.get('IpcMode') or 'private'}",
        f"Memory: {host.get('Memory') or 0} | NanoCpus: {host.get('NanoCpus') or 0} | PidsLimit: {host.get('PidsLimit')}",
        f"ReadonlyRootfs: {bool(host.get('ReadonlyRootfs'))}",
        f"RestartPolicy: {(host.get('RestartPolicy') or {}).get('Name') or 'no'}",
    ]
    ports = []
    for port, bindings in (host.get("PortBindings") or {}).items():
        for b in bindings or []:
            ports.append(f"{b.get('HostIp') or '0.0.0.0'}:{b.get('HostPort')}->{port}")
    lines.append("PortBindings: " + (", ".join(ports) or "(none)"))
    mounts = [f"{m.get('Source')} -> {m.get('Destination')} ({'rw' if m.get('RW', True) else 'ro'})" for m in inspect.get("Mounts") or []]
    lines.append("Mounts: " + ("; ".join(mounts) or "(none)"))
    lines.append("Env names: " + (", ".join(str(e).split("=", 1)[0] for e in config.get("Env") or []) or "(none)") + " (values not recorded)")
    return "\n".join(lines)
