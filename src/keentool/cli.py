from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
import time
from typing import Any

from agent_tool_base import (
    Credentials,
    DeviceProfile,
    DeviceRegistry,
    ExitCode,
    SuppressionManager,
    ToolError,
    assert_no_redacted,
    check_skill_hint,
    filter_issues_by_cadence,
    format_grouped_issues,
    install_skill,
    introspect_parser,
    parse_duration_sec,
    project_fields,
    redact_data,
)

from .client import KeeneticClient, KeeneticError, group_unreplied_conntrack

_CURRENT_FIELDS: str | None = None
_UNMASK: bool = False


def _parse_env_file(path: Path) -> None:
    if not path.is_file():
        return
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip("'\"")
            if key not in os.environ:
                os.environ[key] = val
    except Exception:
        pass


def _load_env_file() -> None:
    """Load .env from cwd/parents, falling back to ~/.config/keentool/.env (or legacy ~/.config/keenctl/.env)."""
    cwd = Path.cwd()
    for directory in [cwd, *cwd.parents]:
        env_path = directory / ".env"
        if env_path.is_file():
            _parse_env_file(env_path)
            break

    xdg_config = Path(os.getenv("XDG_CONFIG_HOME", Path.home() / ".config"))
    global_env = xdg_config / "keentool" / ".env"
    if not global_env.is_file():
        global_env = xdg_config / "keenctl" / ".env"
    _parse_env_file(global_env)


def _output(
    data: Any,
    raw_json: bool = False,
    fields: str | None = None,
    unmask: bool | None = None,
) -> None:
    """Output data, adapting to TTY vs pipe/agent, with field projection and secret redaction."""
    is_tty = sys.stdout.isatty() and not raw_json

    effective_fields = fields if fields is not None else _CURRENT_FIELDS
    if effective_fields and data is not None:
        data = project_fields(data, effective_fields)

    effective_unmask = _UNMASK if unmask is None else unmask
    if not effective_unmask:
        data = redact_data(data)

    if isinstance(data, (dict, list)):
        indent = 2 if is_tty else None
        text = json.dumps(data, indent=indent, ensure_ascii=False)
        print(text)
    else:
        print(str(data))


def _format_router_table(profiles: list[dict[str, Any]], is_tty: bool = True) -> None:
    if not profiles:
        print("No router profiles registered. Use 'keen router add <name> --host <host>' to add one.")
        return

    bold = "\033[1m" if is_tty else ""
    dim = "\033[2m" if is_tty else ""
    green = "\033[32m" if is_tty else ""
    reset = "\033[0m" if is_tty else ""

    header = f"{'ROUTER':<16} {'HOST':<28} {'USER':<10} {'ALIASES':<22} {'STATUS'}"
    print(f"{bold}{header}{reset}")
    print(f"{dim}{'-' * 84}{reset}")

    for p in profiles:
        active = p.get("active", False)
        marker = "* " if active else "  "
        name = marker + p.get("name", "")
        host = p.get("host", "")
        user = p.get("user", "")
        aliases = ", ".join(p.get("aliases", []))
        status_str = f"{green}active{reset}" if active else ""
        row = f"{name:<16} {host:<28} {user:<10} {aliases:<22} {status_str}"
        print(row)


def _bootstrap_default_registry(registry: DeviceRegistry) -> None:
    """Bootstrap registry from existing ~/.config/keentool/.env if routers.json doesn't exist."""
    if registry.file_path.is_file():
        return
    env_host = os.getenv("KEENETIC_HOST")
    env_user = os.getenv("KEENETIC_USER", "admin")
    if env_host:
        p_name = "relay" if "relay" in env_host.lower() else "default"
        aliases = ["relay", "extra", "10.122"] if p_name == "relay" else ["default"]
        profile = DeviceProfile(
            name=p_name,
            host=env_host,
            user=env_user,
            description="Default router from .env",
            aliases=aliases,
        )
        registry.add(profile, make_active=True)
        env_pass = os.getenv("KEENETIC_PASSWORD")
        if env_pass:
            creds = Credentials(service="keentool")
            creds.set(f"{env_user}@{env_host}", env_pass)
            creds.set(p_name, env_pass)


def _format_log_line(entry: dict[str, Any], is_tty: bool = True) -> str:
    timestamp = entry.get("timestamp", "")
    ident = entry.get("ident", "")
    level = entry.get("level", "Info")
    label = entry.get("label") or (level[0].upper() if level else "I")
    message = entry.get("message", "")

    if is_tty:
        dim = "\033[2m"
        bold = "\033[1m"
        reset = "\033[0m"
        lvl_color = reset
        lvl_low = level.lower()
        if any(x in lvl_low for x in ("err", "crit", "alert", "emerg")):
            lvl_color = "\033[1;31m"
        elif "warn" in lvl_low:
            lvl_color = "\033[33m"
        elif "notice" in lvl_low:
            lvl_color = "\033[36m"

        return f"{dim}{timestamp}{reset} {dim}[{reset}{bold}{ident}{reset}{dim}]{reset} {lvl_color}[{label}]{reset} {message}"
    else:
        return f"{timestamp} [{ident}] [{label}] {message}"


def _format_conntrack_table(conns: list[dict[str, Any]], unreplied_only: bool = False, is_tty: bool = True) -> None:
    if not conns:
        if unreplied_only:
            print("No unreplied connections found (all tracked connections received responses).")
        else:
            print("No connection tracking entries found.")
        return

    title = f"Unreplied Connections ({len(conns)} found):" if unreplied_only else f"Connection Tracking Table ({len(conns)} entries):"
    if is_tty:
        bold = "\033[1m"
        reset = "\033[0m"
        print(f"{bold}{title}{reset}\n")
    else:
        print(f"{title}\n")

    hdr_fmt = "{:<5}  {:<32}  {:<26}  {:<14}  {:>9}  {:>9}"
    row_fmt = "{:<5}  {:<32}  {:<26}  {:<14}  {:>9}  {:>9}"

    header = hdr_fmt.format("PROTO", "SOURCE", "DESTINATION", "SERVICE", "SENT PKT", "RECV PKT")
    if is_tty:
        print(f"\033[4m{header}\033[0m")
    else:
        print(header)
        print("-" * len(header))

    for c in conns:
        proto = c.get("protocol", "")
        src = c.get("src", "")
        sport = c.get("sport")
        src_name = c.get("src_name")
        dst = c.get("dst", "")
        dport = c.get("dport")
        dst_name = c.get("dst_name")
        service = c.get("service", "")
        pkts_sent = c.get("packets", 0)
        pkts_recv = c.get("packets_recv", 0)

        src_str = f"{src}:{sport}" if sport else src
        if src_name:
            src_str = f"{src_str} ({src_name})"
        if len(src_str) > 32:
            src_str = src_str[:29] + "..."

        dst_str = f"{dst}:{dport}" if dport else dst
        if dst_name:
            dst_str = f"{dst_str} ({dst_name})"
        if len(dst_str) > 26:
            dst_str = dst_str[:23] + "..."

        line = row_fmt.format(proto, src_str, dst_str, service or "-", str(pkts_sent), str(pkts_recv))
        if is_tty and unreplied_only:
            print(f"\033[33m{line}\033[0m")
        else:
            print(line)


def _format_conntrack_grouped(grouped: list[dict[str, Any]], is_tty: bool = True) -> None:
    if not grouped:
        print("No unreplied connections found (all tracked connections received responses).")
        return

    total_conns = sum(g["conns_count"] for g in grouped)
    title = f"Unreplied Connections (Grouped by Target: {len(grouped)} targets, {total_conns} total connections):"
    if is_tty:
        bold = "\033[1m"
        reset = "\033[0m"
        print(f"{bold}{title}{reset}\n")
    else:
        print(f"{title}\n")

    hdr_fmt = "{:<24}  {:<5}  {:<14}  {:>6}  {:>9}  {}"
    row_fmt = "{:<24}  {:<5}  {:<14}  {:>6}  {:>9}  {}"

    header = hdr_fmt.format("TARGET", "PROTO", "SERVICE", "CONNS", "SENT PKT", "SOURCES")
    if is_tty:
        print(f"\033[4m{header}\033[0m")
    else:
        print(header)
        print("-" * len(header))

    for g in grouped:
        target = f"{g['dst']}:{g['dport']}" if g.get("dport") else g["dst"]
        if g.get("dst_name"):
            target = f"{target} ({g['dst_name']})"
        if len(target) > 24:
            target = target[:21] + "..."

        proto = g.get("protocol", "")
        service = g.get("service") or "-"
        conns_cnt = str(g.get("conns_count", 0))
        pkts = str(g.get("packets", 0))
        sources_str = ", ".join(g.get("sources", []))

        line = row_fmt.format(target, proto, service, conns_cnt, pkts, sources_str)
        if is_tty:
            print(f"\033[33m{line}\033[0m")
        else:
            print(line)


def _format_hosts_table(hosts: list[dict[str, Any]], is_tty: bool = True) -> None:
    if not hosts:
        print("No connected hosts found matching criteria.")
        return

    title = f"Connected Clients ({len(hosts)} found):"
    if is_tty:
        print(f"\033[1m{title}\033[0m\n")
    else:
        print(f"{title}\n")

    hdr_fmt = "{:<16}  {:<24}  {:<17}  {:<12}  {:<10}  {:>6}"
    row_fmt = "{:<16}  {:<24}  {:<17}  {:<12}  {:<10}  {:>6}"

    header = hdr_fmt.format("IP", "NAME", "MAC", "INTERFACE", "POLICY", "ACTIVE")
    if is_tty:
        print(f"\033[4m{header}\033[0m")
    else:
        print(header)
        print("-" * len(header))

    for h in hosts:
        ip = h.get("ip") or "-"
        name = h.get("name") or "Unknown"
        if len(name) > 24:
            name = name[:21] + "..."
        mac = h.get("mac") or "-"
        iface = h.get("interface") or "-"
        pol = h.get("policy") or "Main"
        act = "yes" if h.get("active") else "no"

        line = row_fmt.format(ip, name, mac, iface, pol, act)
        if is_tty and not h.get("active"):
            print(f"\033[2m{line}\033[0m")
        else:
            print(line)


def _format_wifi_table(stations: list[dict[str, Any]], is_tty: bool = True) -> None:
    if not stations:
        print("No associated Wi-Fi stations found.")
        return

    title = f"Wi-Fi Associated Stations ({len(stations)} connected):"
    if is_tty:
        print(f"\033[1m{title}\033[0m\n")
    else:
        print(f"{title}\n")

    hdr_fmt = "{:<16}  {:<22}  {:<17}  {:>7}  {:>7}  {:>7}  {:>7}  {}"
    row_fmt = "{:<16}  {:<22}  {:<17}  {:>7}  {:>7}  {:>7}  {:>7}  {}"

    header = hdr_fmt.format("IP", "NAME", "MAC", "RSSI", "TX", "RX", "UPTIME", "AP")
    if is_tty:
        print(f"\033[4m{header}\033[0m")
    else:
        print(header)
        print("-" * len(header))

    for s in stations:
        ip = s.get("ip") or "-"
        name = s.get("name") or "Unknown"
        if len(name) > 22:
            name = name[:19] + "..."
        mac = s.get("mac") or "-"
        rssi_val = s.get("rssi")
        rssi_str = f"{rssi_val}dBm" if rssi_val is not None else "-"
        tx_str = f"{s.get('txrate')}M" if s.get("txrate") is not None else "-"
        rx_str = f"{s.get('rxrate')}M" if s.get("rxrate") is not None else "-"
        try:
            up_s = int(s.get("uptime", 0))
        except (ValueError, TypeError):
            up_s = 0
        up_str = f"{up_s // 60}m" if up_s >= 60 else f"{up_s}s"
        ap = s.get("ap") or "-"



        line = row_fmt.format(ip, name, mac, rssi_str, tx_str, rx_str, up_str, ap)
        if is_tty and rssi_val is not None and rssi_val < -80:
            print(f"\033[33m{line}\033[0m")
        else:
            print(line)


def _format_diag_report(diag: dict[str, Any], is_tty: bool = True) -> None:
    status = diag.get("status", "ok")
    system = diag.get("system", {})
    checks = diag.get("checks", {})
    issues = diag.get("issues", [])

    bold = "\033[1m" if is_tty else ""
    dim = "\033[2m" if is_tty else ""
    reset = "\033[0m" if is_tty else ""
    green = "\033[32m" if is_tty else ""
    yellow = "\033[33m" if is_tty else ""
    red = "\033[1;31m" if is_tty else ""

    status_tag = (
        f"{green}[OK]{reset}"
        if status == "ok"
        else f"{yellow}[WARNING]{reset}"
        if status == "warning"
        else f"{red}[CRITICAL]{reset}"
    )

    model = system.get("model", "Keenetic")
    release = system.get("release", "")
    dev_name = system.get("device_name", "")
    raw_uptime = system.get("uptime")
    if raw_uptime is None:
        uptime_hrs = "N/A"
    else:
        try:
            uptime_s = int(raw_uptime)
            uptime_hrs = f"{uptime_s // 3600}h {(uptime_s % 3600) // 60}m"
        except (ValueError, TypeError):
            uptime_hrs = "N/A"


    target = diag.get("_target") or {}
    target_host = target.get("host") or ""
    target_prof = target.get("profile") or ""
    target_str = f"Target: {bold}{target_host}{reset}" + (f" ({target_prof})" if target_prof else "")

    print(f"{bold}=== Keenetic Diagnostic Report ==={reset}")
    if target_host:
        print(target_str)
    print(f"Device: {bold}{dev_name or model}{reset} ({model}, KeeneticOS {release})  Uptime: {uptime_hrs}")
    print(f"Overall Health: {status_tag}\n")

    print(f"{bold}--- Subsystem Checks ---{reset}")
    for name, chk in checks.items():
        st = chk.get("status", "ok")
        tag = (
            f"{green}PASS{reset}"
            if st == "ok"
            else f"{yellow}WARN{reset}"
            if st == "warn"
            else f"{red}FAIL{reset}"
        )
        details_list = [f"{k}={v}" for k, v in chk.items() if k != "status" and v is not None]
        details_str = f" ({', '.join(details_list)})" if details_list else ""
        print(f"  [{tag}] {name:<12}{dim}{details_str}{reset}")
    print()

    if not issues:
        print(f"{green}{bold}No network anomalies or stability issues detected.{reset}")
        return

    print(f"{bold}--- Detected Issues & Anomalies ({len(issues)}) ---{reset}")
    for i, issue in enumerate(issues, 1):
        sev = issue.get("severity", "info")
        sev_color = red if sev == "critical" else yellow if sev == "warning" else dim
        sev_label = f"[{sev.upper()}]"
        title = issue.get("title", "")
        desc = issue.get("description", "")
        rec = issue.get("recommendation", "")

        print(f"{i}. {sev_color}{sev_label}{reset} {bold}{title}{reset}")
        print(f"   {dim}Details:{reset}        {desc}")
        if rec:
            print(f"   {dim}Recommendation:{reset} {rec}")
        print()

    suppressed = diag.get("suppressed_issues", [])
    if suppressed:
        print(f"{dim}--- Muted / Suppressed ({len(suppressed)}) ---{reset}")
        for s in suppressed:
            print(f"  {dim}[MUTED] [{s.get('code', 'UNKNOWN')}] {s.get('title', '')}{reset}")
        print()


_format_doctor_report = _format_diag_report


def _format_size(size_bytes: int) -> str:
    if size_bytes <= 0:
        return "-"
    if size_bytes < 1024:
        return f"{size_bytes} B"
    if size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.0f} KB"
    return f"{size_bytes / (1024 * 1024):.1f} MB"


def _format_components_table(comps: list[dict[str, Any]], is_tty: bool = True) -> None:
    if not comps:
        print("No components found matching criteria.")
        return

    bold = "\033[1m" if is_tty else ""
    dim = "\033[2m" if is_tty else ""
    green = "\033[32m" if is_tty else ""
    cyan = "\033[36m" if is_tty else ""
    yellow = "\033[33m" if is_tty else ""
    reset = "\033[0m" if is_tty else ""

    installed_count = sum(1 for c in comps if c.get("installed"))
    title = f"KeeneticOS Components ({installed_count} installed, {len(comps)} listed):"
    print(f"{bold}{title}{reset}\n")

    hdr_fmt = "{:<26}  {:<12}  {:>8}  {}"
    header = hdr_fmt.format("NAME", "STATUS", "SIZE", "DESCRIPTION")
    print(f"{bold}{header}{reset}")
    print(f"{dim}{'-' * 85}{reset}")

    # Group components by group category
    groups: dict[str, list[dict[str, Any]]] = {}
    for c in comps:
        grp = c.get("group") or "Other"
        groups.setdefault(grp, []).append(c)

    for grp_idx, (grp_name, items) in enumerate(groups.items()):
        if grp_idx > 0:
            print()
        # Group section header banner in the Name column
        grp_inst = sum(1 for item in items if item.get("installed"))
        print(f"{bold}{yellow}▶ {grp_name}{reset} {dim}({grp_inst}/{len(items)} installed){reset}")

        for c in items:
            name = c.get("name", "")
            is_inst = c.get("installed", False)
            status_str = "installed" if is_inst else "available"
            status_colored = f"{green}{status_str}{reset}" if is_inst else f"{dim}{status_str}{reset}"
            size_str = _format_size(c.get("size", 0))
            desc = c.get("description", "")

            amnezia = c.get("amnezia")
            if amnezia and amnezia.get("supported"):
                proto = amnezia.get("protocol", "AWG")
                st = amnezia.get("status", "")
                badge = f"[{cyan}AmneziaWG: {proto} {st}{reset}]"
                desc = f"{desc} {badge}" if desc else badge

            print(hdr_fmt.format(f"  {name}", status_colored, size_str, desc))


def _format_update_table(status: dict[str, Any], is_tty: bool = True) -> None:
    bold = "\033[1m" if is_tty else ""
    dim = "\033[2m" if is_tty else ""
    green = "\033[32m" if is_tty else ""
    yellow = "\033[33m" if is_tty else ""
    cyan = "\033[36m" if is_tty else ""
    reset = "\033[0m" if is_tty else ""

    cur_ver = status.get("current_version", "")
    cur_title = status.get("current_title", "")
    active_ch = status.get("active_channel", "")
    model = status.get("model", "")

    print(f"{bold}KeeneticOS Firmware Status & Channels ({model}):{reset}")
    print(f"Current Version: {cyan}{cur_title}{reset} ({cur_ver}) | Active Channel: {bold}{active_ch}{reset}\n")

    hdr_fmt = "{:<12}  {:<16}  {:<18}  {}"
    header = hdr_fmt.format("CHANNEL", "TARGET TITLE", "TARGET VERSION", "STATUS")
    print(f"{bold}{header}{reset}")
    print(f"{dim}{'-' * 70}{reset}")

    for ch_info in status.get("channels", []):
        ch = ch_info.get("channel", "")
        is_active = ch_info.get("is_active", False)
        t_ver = ch_info.get("target_version") or "-"
        t_title = ch_info.get("target_title") or "-"
        upd_avail = ch_info.get("update_available", False)

        ch_col = f"{bold}{ch} *{reset}" if is_active else ch

        if not t_ver or t_ver == "-":
            status_str = f"{dim}No image available{reset}"
        elif upd_avail:
            badge = "active channel" if is_active else "alternative channel"
            status_str = f"{yellow}Update available ({badge}){reset}"
        else:
            status_str = f"{green}Up to date{reset}"

        print(hdr_fmt.format(ch_col, t_title, t_ver, status_str))

    print(f"\n{dim}* indicates currently configured update channel{reset}")


def _format_capabilities_report(caps: dict[str, Any], is_tty: bool = True) -> None:
    bold = "\033[1m" if is_tty else ""
    dim = "\033[2m" if is_tty else ""
    green = "\033[32m" if is_tty else ""
    yellow = "\033[33m" if is_tty else ""
    red = "\033[31m" if is_tty else ""
    reset = "\033[0m" if is_tty else ""

    dev = caps.get("device", {})
    vpn = caps.get("vpn", {})
    routing = caps.get("routing", {})
    ext = caps.get("extensions", {})

    print(f"{bold}=== Keenetic Router Capabilities ==={reset}")
    model = dev.get("model") or "Keenetic"
    release = dev.get("release") or ""
    title = dev.get("title") or release
    arch = dev.get("arch") or ""
    print(f"Device:        {bold}{model}{reset}, KeeneticOS {bold}{title}{reset} ({release}) [{arch}]")
    print(f"Components:    {caps.get('installed_components_count', 0)} installed\n")

    print(f"{bold}--- VPN & Tunneling Capabilities ---{reset}")
    wg = vpn.get("wireguard", {})
    if wg.get("installed"):
        wg_status = f"{green}[INSTALLED]{reset}"
    else:
        wg_status = f"{yellow}[AVAILABLE - NOT INSTALLED]{reset}"
    print(f"  WireGuard:     {wg_status} (component: wireguard)")

    awg = vpn.get("amnezia", {})
    if awg.get("supported"):
        awg_proto = awg.get("protocol")
        awg_st = awg.get("status")
        st_color = green if awg_st == "ready" else yellow
        print(f"  AmneziaWG:     {green}[SUPPORTED: {awg_proto}]{reset} {st_color}[STATUS: {awg_st.upper()}]{reset}")
        print(f"                 {dim}Details: {awg.get('details')}{reset}")
    else:
        print(f"  AmneziaWG:     {red}[NOT SUPPORTED]{reset} (KeeneticOS < 4.2)")

    ovpn = vpn.get("openvpn", {})
    ovpn_st = f"{green}[INSTALLED]{reset}" if ovpn.get("installed") else f"{dim}[available]{reset}"
    print(f"  OpenVPN:       {ovpn_st}")

    zt = vpn.get("zerotier", {})
    zt_st = f"{green}[INSTALLED]{reset}" if zt.get("installed") else f"{dim}[available]{reset}"
    print(f"  ZeroTier:      {zt_st}")

    sstp = vpn.get("sstp", {})
    sstp_st = f"{green}[INSTALLED]{reset}" if sstp.get("installed") else f"{dim}[available]{reset}"
    if sstp.get("server_installed"):
        sstp_st += " (server)"
    print(f"  SSTP:          {sstp_st}\n")

    print(f"{bold}--- Traffic Routing & Split Tunneling ---{reset}")
    fqdn = routing.get("fqdn_domain_routing", {})
    if fqdn.get("supported"):
        print(f"  FQDN Routing:  {green}[SUPPORTED]{reset} ({fqdn.get('method')})")
    else:
        print(f"  FQDN Routing:  {yellow}[NOT NATIVE]{reset} (Requires KeeneticOS 5.0+ or OPKG/ipset)")
    print()

    print(f"{bold}--- System Extensions ---{reset}")
    opkg_st = f"{green}[INSTALLED]{reset}" if ext.get("opkg") else f"{dim}[available]{reset}"
    print(f"  OPKG/Entware:  {opkg_st}")
    print()


def _format_services_table(services: list[dict[str, Any]], is_tty: bool = True) -> None:
    if not services:
        print("No services found.")
        return

    title = f"Router Services & Management Daemons ({len(services)} found):"
    bold = "\033[1m" if is_tty else ""
    dim = "\033[2m" if is_tty else ""
    green = "\033[32m" if is_tty else ""
    red = "\033[31m" if is_tty else ""
    yellow = "\033[33m" if is_tty else ""
    reset = "\033[0m" if is_tty else ""

    if is_tty:
        print(f"{bold}{title}{reset}\n")
    else:
        print(f"{title}\n")

    hdr_fmt = "{:<24}  {:<10}  {:<12}  {:<16}  {}"
    row_fmt = "{:<24}  {:<10}  {:<12}  {:<16}  {}"

    header = hdr_fmt.format("SERVICE", "STATUS", "PORTS", "ACCESS", "DETAILS")
    if is_tty:
        print(f"\033[4m{header}\033[0m")
    else:
        print(header)
        print("-" * len(header))

    for s in services:
        title_str = s.get("title") or s.get("name") or "Unknown"
        if len(title_str) > 24:
            title_str = title_str[:21] + "..."
        enabled = s.get("enabled", False)
        status_str = "active" if enabled else "disabled"
        status_colored = f"{green}{status_str}{reset}" if enabled else f"{dim}{status_str}{reset}"
        ports = s.get("ports", [])
        port_str = ", ".join(str(p) for p in ports) if ports else "-"
        access = s.get("security_level") or "-"
        access_colored = access
        if is_tty:
            if "public" in access and "ssl" not in access and s.get("name") in ("telnet", "http"):
                access_colored = f"{red}{access}{reset}"
            elif "public" in access:
                access_colored = f"{yellow}{access}{reset}"
            else:
                access_colored = f"{dim}{access}{reset}"

        details = s.get("details") or "-"
        line = row_fmt.format(title_str, status_colored, port_str, access_colored, details)
        if is_tty and not enabled:
            print(f"{dim}{line}{reset}")
        else:
            print(line)


def _mask_to_cidr(mask: str | None) -> str:
    if not mask:
        return ""
    try:
        import ipaddress
        return str(ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen)
    except Exception:
        return mask


def _format_interfaces_table(interfaces: list[dict[str, Any]], is_tty: bool = True) -> None:
    if not interfaces:
        print("No network interfaces found.")
        return

    bold = "\033[1m" if is_tty else ""
    dim = "\033[2m" if is_tty else ""
    green = "\033[32m" if is_tty else ""
    red = "\033[31m" if is_tty else ""
    reset = "\033[0m" if is_tty else ""

    active_count = sum(1 for iface in interfaces if iface.get("state") == "up" or iface.get("link") == "up")
    title = f"Network Interfaces ({len(interfaces)} total, {active_count} active):"
    print(f"{bold}{title}{reset}\n")

    hdr_fmt = "{:<28}  {:<15}  {:<7}  {:<7}  {:<20}  {}"
    row_fmt = "{:<28}  {:<15}  {:<7}  {:<7}  {:<20}  {}"

    header = hdr_fmt.format("NAME", "TYPE", "STATE", "LINK", "IP / MASK", "DESCRIPTION")
    print(f"{bold}{header}{reset}")
    print(f"{dim}{'-' * 95}{reset}")

    for iface in interfaces:
        name = iface.get("name", "")
        itype = iface.get("type", "")
        state = iface.get("state", "down")
        link = iface.get("link", "down")
        ip = iface.get("ip")
        mask = iface.get("mask")
        desc = iface.get("description", "")

        if ip and mask:
            cidr = _mask_to_cidr(mask)
            ip_str = f"{ip}/{cidr}" if cidr else ip
        elif ip:
            ip_str = ip
        else:
            ip_str = "-"

        if is_tty:
            if state != "up" and link != "up":
                line = row_fmt.format(name, itype, state, link, ip_str, desc)
                print(f"{dim}{line}{reset}")
                continue

            state_color = green if state == "up" else red
            link_color = green if link == "up" else red
            name_col = f"{name:<28}"
            type_col = f"{itype:<15}"
            state_col = f"{state_color}{state:<7}{reset}"
            link_col = f"{link_color}{link:<7}{reset}"
            ip_col = f"{ip_str:<20}"
            print(f"{name_col}  {type_col}  {state_col}  {link_col}  {ip_col}  {desc}")
        else:
            print(row_fmt.format(name, itype, state, link, ip_str, desc))


def _format_bytes(num_bytes: int | float | None) -> str:
    if num_bytes is None:
        return "-"
    n = float(num_bytes)
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if n < 1024.0 or unit == "TB":
            if unit in ("B", "KB"):
                return f"{int(n)} {unit}"
            return f"{n:.1f} {unit}"
        n /= 1024.0
    return f"{n:.1f} GB"


def _format_handshake(seconds: int | None) -> str:
    if seconds is None or seconds < 0:
        return "never"
    if seconds < 60:
        return f"{seconds}s"
    minutes = seconds // 60
    rem_sec = seconds % 60
    if minutes < 60:
        return f"{minutes}m {rem_sec:02d}s" if rem_sec else f"{minutes}m"
    hours = minutes // 60
    rem_min = minutes % 60
    return f"{hours}h {rem_min:02d}m"


def _pad(text: str, width: int, align: str = "<") -> str:
    """Pad string to visible character width, ignoring ANSI color codes."""
    import re
    visible_len = len(re.sub(r"\033\[[0-9;]*m", "", text))
    pad_len = max(0, width - visible_len)
    if align == ">":
        return (" " * pad_len) + text
    return text + (" " * pad_len)


def _format_mb_pair(rx_bytes: int | float | None, tx_bytes: int | float | None) -> str:
    if rx_bytes is None and tx_bytes is None:
        return "-"
    rx = (rx_bytes or 0) / (1024 * 1024)
    tx = (tx_bytes or 0) / (1024 * 1024)
    return f"{rx:.1f} / {tx:.1f}"


def _format_wireguard_table(wg_interfaces: list[dict[str, Any]], is_tty: bool = True) -> None:
    if not wg_interfaces:
        print("No WireGuard / AmneziaWG interfaces found.")
        return

    bold = "\033[1m" if is_tty else ""
    dim = "\033[2m" if is_tty else ""
    green = "\033[32m" if is_tty else ""
    red = "\033[31m" if is_tty else ""
    cyan = "\033[36m" if is_tty else ""
    reset = "\033[0m" if is_tty else ""

    active_count = sum(1 for iface in wg_interfaces if iface.get("state") == "up" or iface.get("link") == "up")
    title = f"WireGuard Interfaces ({len(wg_interfaces)} configured, {active_count} active):"
    print(f"{bold}{title}{reset}\n")

    cols = [
        ("IFACE", 11, "<"),
        ("NAME / DESC", 18, "<"),
        ("TYPE", 5, "<"),
        ("STATUS", 8, "<"),
        ("IP", 14, "<"),
        ("ENDPOINT", 21, "<"),
        ("HANDSHAKE", 10, ">"),
        ("RX/TX МБ", 16, ">"),
    ]

    header = "  ".join(_pad(c[0], c[1], c[2]) for c in cols)
    print(f"{bold}{header}{reset}")
    print(f"{dim}{'-' * len(header)}{reset}")

    for iface in wg_interfaces:
        name = iface.get("name", "")
        desc = iface.get("description", "") or "-"
        state = iface.get("state", "down")
        link = iface.get("link", "down")

        is_awg = iface.get("is_amnezia", False)
        type_str = "AWG2" if is_awg else "WG"
        type_colored = f"{cyan}{type_str}{reset}" if is_tty and is_awg else type_str

        ip = iface.get("ip")
        ip_str = ip if ip else "-"

        peers = iface.get("peers", [])

        if not peers:
            status_str = "down" if (state != "up" or link != "up") else "offline"
            status_colored = f"{red}{status_str}{reset}" if is_tty else status_str
            row = [
                name,
                desc,
                type_colored,
                status_colored,
                ip_str,
                "-",
                "-",
                "-",
            ]
            print("  ".join(_pad(row[i], cols[i][1], cols[i][2]) for i in range(len(cols))))
            continue

        p0 = peers[0]
        ep0 = p0.get("endpoint", "-")
        online0 = p0.get("online", False)

        if state != "up" or link != "up":
            status_str = "down"
            status_colored = f"{dim}{status_str}{reset}" if is_tty else status_str
        elif online0:
            status_str = "online"
            status_colored = f"{green}{status_str}{reset}" if is_tty else status_str
        else:
            status_str = "offline"
            status_colored = f"{red}{status_str}{reset}" if is_tty else status_str

        hs_str = _format_handshake(p0.get("last_handshake"))
        rxtx = _format_mb_pair(p0.get("rx_bytes"), p0.get("tx_bytes"))

        row0 = [
            name,
            desc,
            type_colored,
            status_colored,
            ip_str,
            ep0,
            hs_str,
            rxtx,
        ]
        print("  ".join(_pad(row0[i], cols[i][1], cols[i][2]) for i in range(len(cols))))

        for p in peers[1:]:
            ep = p.get("endpoint", "-")
            on = p.get("online", False)
            p_status_str = "online" if on else "offline"
            p_status_colored = f"{green}{p_status_str}{reset}" if (is_tty and on) else (f"{red}{p_status_str}{reset}" if is_tty else p_status_str)
            p_hs = _format_handshake(p.get("last_handshake"))
            p_rxtx = _format_mb_pair(p.get("rx_bytes"), p.get("tx_bytes"))
            p_desc = f"└─ peer: {p.get('description')}" if p.get("description") else "└─ peer"
            p_row = [
                "",
                p_desc,
                "",
                p_status_colored,
                "",
                ep,
                p_hs,
                p_rxtx,
            ]
            print("  ".join(_pad(p_row[i], cols[i][1], cols[i][2]) for i in range(len(cols))))

    print()



def _format_policies_table(
    policies: list[dict[str, Any]],
    show_clients: bool = False,
    is_tty: bool = True,
) -> None:
    if not policies:
        print("No routing policies found.")
        return

    bold = "\033[1m" if is_tty else ""
    dim = "\033[2m" if is_tty else ""
    cyan = "\033[36m" if is_tty else ""
    green = "\033[32m" if is_tty else ""
    red = "\033[31m" if is_tty else ""
    reset = "\033[0m" if is_tty else ""

    print(f"{bold}Routing Policies ({len(policies)} configured):{reset}\n")

    hdr_fmt = "{:<10}  {:<26}  {:<16}  {:<6}  {}"
    row_fmt = "{:<10}  {:<26}  {:<16}  {:<6}  {}"

    for pol in policies:
        pid = pol.get("id", "")
        desc = pol.get("description", "")
        desc_str = f" - {desc}" if desc else ""
        active_gw = pol.get("active_gateway") or "none"
        clients = pol.get("clients", [])
        c_count = pol.get("clients_count", len(clients))

        title = f"[{pid}]{desc_str} (Active GW: {active_gw}, Clients: {c_count}):"
        print(f"{bold}{title}{reset}")

        details = pol.get("interface_details", [])
        if details:
            header = hdr_fmt.format("PRIORITY", "INTERFACE", "TYPE", "LINK", "DESCRIPTION")
            print(f"{bold}{header}{reset}")
            print(f"{dim}{'-' * 85}{reset}")

            pri_idx = 1
            for item in details:
                iname = item.get("name", "")
                itype = item.get("type", "") or "-"
                role = item.get("role", "")
                is_active = item.get("active", False)
                link = item.get("link", "down")
                desc_i = item.get("description", "")

                if role == "denied":
                    pri_label = "-"
                    desc_label = desc_i
                else:
                    if is_active:
                        pri_label = f"{pri_idx}*"
                        desc_label = f"{desc_i} (Active Gateway)" if desc_i else "(Active Gateway)"
                    else:
                        pri_label = str(pri_idx)
                        desc_label = desc_i
                    pri_idx += 1

                if is_tty:
                    link_color = green if link == "up" else red
                    link_col = f"{link_color}{link:<6}{reset}"

                    if role == "denied":
                        pri_col = f"{dim}{pri_label:<10}{reset}"
                        iface_col = f"{dim}{iname:<26}{reset}"
                        type_col = f"{dim}{itype:<16}{reset}"
                        desc_col = f"{dim}{desc_label}{reset}"
                    elif is_active:
                        pri_col = f"{green}{bold}{pri_label:<10}{reset}"
                        iface_col = f"{bold}{iname:<26}{reset}"
                        type_col = f"{itype:<16}"
                        desc_col = f"{green}{desc_label}{reset}"
                    else:
                        pri_col = f"{pri_label:<10}"
                        iface_col = f"{iname:<26}"
                        type_col = f"{itype:<16}"
                        desc_col = desc_label

                    print(f"{pri_col}  {iface_col}  {type_col}  {link_col}  {desc_col}")
                else:
                    print(row_fmt.format(pri_label, iname, itype, link, desc_label))
        else:
            ifaces = pol.get("interfaces", [])
            if ifaces:
                header = hdr_fmt.format("PRIORITY", "INTERFACE", "TYPE", "LINK", "DESCRIPTION")
                print(f"{bold}{header}{reset}")
                print(f"{dim}{'-' * 85}{reset}")
                for idx, iface in enumerate(ifaces, 1):
                    pri_label = f"{idx}*" if iface == active_gw else str(idx)
                    print(row_fmt.format(pri_label, iface, "-", "up", ""))
            else:
                print(f"  {dim}(No specific interfaces configured){reset}")

        if c_count > 0:
            if show_clients or c_count <= 5:
                print(f"\n  {dim}Assigned Clients ({c_count}):{reset}")
                for c in clients:
                    ip_str = c.get("ip") or "-"
                    name_str = c.get("name") or "Unknown"
                    mac_str = c.get("mac") or "-"
                    print(f"    - {ip_str:<15} {mac_str:<17} {name_str}")
            else:
                print(f"\n  {dim}Assigned Clients ({c_count}):{reset}")
                for c in clients[:3]:
                    ip_str = c.get("ip") or "-"
                    name_str = c.get("name") or "Unknown"
                    mac_str = c.get("mac") or "-"
                    print(f"    - {ip_str:<15} {mac_str:<17} {name_str}")
                remaining = c_count - 3
                print(f"    {dim}... and {remaining} more clients (use --clients / -c to display all){reset}")
        else:
            print(f"\n  {dim}Assigned Clients:{reset} none (default unassigned clients)")
        print()


def _format_pingcheck_table(pc_data: dict[str, Any], is_tty: bool = True) -> None:
    bold = "\033[1m" if is_tty else ""
    dim = "\033[2m" if is_tty else ""
    green = "\033[32m" if is_tty else ""
    red = "\033[31m" if is_tty else ""
    yellow = "\033[33m" if is_tty else ""
    reset = "\033[0m" if is_tty else ""

    profiles = pc_data.get("profiles", {})
    status = pc_data.get("status", [])

    # Map attachments: profile -> list of {interface, status}
    attachments: dict[str, list[dict[str, str]]] = {}
    for entry in status:
        if not isinstance(entry, dict):
            continue
        prof_name = entry.get("profile")
        if not prof_name:
            continue
        if prof_name not in attachments:
            attachments[prof_name] = []
        if_map = entry.get("interface", {})
        if isinstance(if_map, dict):
            for ifname, ifinfo in if_map.items():
                st = ifinfo.get("status", "unknown") if isinstance(ifinfo, dict) else "configured"
                attachments[prof_name].append({"interface": ifname, "status": str(st)})

    print(f"{bold}=== Ping-Check Operational Profiles & Status ==={reset}\n")

    if not profiles and not status:
        print("No active ping-check profiles configured.")
        return

    for prof_name, pdata in profiles.items():
        hosts = pdata.get("host", [])
        hosts_str = ", ".join(hosts) if hosts else "-"
        mode = pdata.get("mode", "icmp")
        port = pdata.get("port")
        mode_str = f"{mode}:{port}" if port else mode
        interval = pdata.get("update-interval", {}).get("seconds", "-")
        max_fails = pdata.get("max-fails", {}).get("count", "-")

        attached = attachments.get(prof_name, [])
        if attached:
            att_strs = []
            for att in attached:
                st = att["status"]
                st_color = green if st == "pass" else (red if st == "fail" else yellow)
                att_strs.append(f"{att['interface']} [{st_color}{st}{reset}]")
            attached_str = ", ".join(att_strs)
        else:
            attached_str = f"{dim}(none){reset}"

        print(f"Profile {bold}{prof_name}{reset} (mode: {mode_str}):")
        print(f"  Targets:       {hosts_str}")
        print(f"  Interval:      {interval}s (max fails: {max_fails})")
        print(f"  Attached to:   {attached_str}")
        print()


def _format_error(err: KeeneticError, raw_json: bool = False) -> None:

    """Format and print KeeneticError nicely for TTY or machine consumers."""
    if raw_json:
        payload = {
            "error": True,
            "type": err.error_type,
            "message": err.message,
            "hint": err.hint,
            **err.details,
        }
        clean_payload = {k: v for k, v in payload.items() if v is not None}
        print(json.dumps(clean_payload, ensure_ascii=False), file=sys.stderr)
    else:
        is_tty = sys.stderr.isatty()
        if is_tty:
            bold_red = "\033[1;31m"
            dim = "\033[2m"
            cyan = "\033[36m"
            reset = "\033[0m"
            print(f"{bold_red}Error:{reset} {err.message}", file=sys.stderr)
            if err.hint:
                print(f"{cyan}Hint:{reset}  {dim}{err.hint}{reset}", file=sys.stderr)
        else:
            print(f"Error: {err.message}", file=sys.stderr)
            if err.hint:
                print(f"Hint:  {err.hint}", file=sys.stderr)


def _normalize_argv(argv: list[str]) -> list[str]:
    """Normalize -p - to --password-stdin, and hoist global flags (like --json) so they can appear anywhere."""
    pass_norm = []
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg in ("-p", "--password", "--ask-pass") and i + 1 < len(argv) and argv[i + 1] == "-":
            pass_norm.append("--password-stdin")
            i += 2
            continue
        pass_norm.append(arg)
        i += 1

    global_args = []
    other_args = []
    i = 0
    while i < len(pass_norm):
        arg = pass_norm[i]
        if arg.startswith("@") and len(arg) > 1:
            global_args.extend(["--router", arg[1:]])
            i += 1
        elif arg in ("-R", "--router") and i + 1 < len(pass_norm):
            global_args.extend(["--router", pass_norm[i + 1]])
            i += 2
        elif arg in ("--json", "--password-stdin", "--ssl", "--https", "--unmask"):
            global_args.append(arg)
            i += 1
        elif arg in ("-H", "--host", "-u", "--user", "--timeout", "--fields") and i + 1 < len(pass_norm):
            global_args.extend([arg, pass_norm[i + 1]])
            i += 2
        elif arg in ("-p", "--ask-pass", "--password"):
            global_args.append(arg)
            i += 1
        else:
            if arg in ("doctor", "diagnose"):
                arg = "diag"
            other_args.append(arg)
            i += 1

    return [*global_args, *other_args]



def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="keentool",
        description="Lightweight RCI control plane for Keenetic routers",
    )
    parser.add_argument(
        "--router",
        "-R",
        default=None,
        help="Target router profile name or alias (e.g. site-110, relay, @110)",
    )
    parser.add_argument(
        "--host",
        "-H",
        default=None,
        help="Router IP, domain, or full URL (default: active profile, $KEENETIC_HOST, or 192.168.1.1)",
    )
    parser.add_argument(
        "--ssl",
        "--https",
        dest="ssl",
        action="store_true",
        default=os.getenv("KEENETIC_SSL", "").lower() in ("1", "true", "yes")
        or os.getenv("KEENETIC_HTTPS", "").lower() in ("1", "true", "yes"),
        help="Force HTTPS connection (default: auto-detect HTTP then HTTPS)",
    )
    parser.add_argument(
        "--user",
        "-u",
        default=None,
        help="Router admin username (default: profile user, $KEENETIC_USER, or admin)",
    )
    parser.add_argument(
        "-p",
        "--ask-pass",
        "--password",
        dest="ask_pass",
        action="store_true",
        help="Prompt interactively for password (safe getpass, no terminal echo)",
    )
    parser.add_argument(
        "--password-stdin",
        action="store_true",
        help="Read password from standard input (stdin)",
    )
    parser.add_argument(
        "--unmask",
        action="store_true",
        help="Disable automatic secret redaction in output (use with care)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Force compact machine-parsable JSON output",
    )
    parser.add_argument(
        "--fields",
        default=None,
        help="Project specific fields using dot-notation (e.g. host.ip,status)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="HTTP request timeout in seconds (default: 10.0)",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # 1. RCI GET
    get_p = subparsers.add_parser("get", help="Query RCI GET path (e.g. show/system, show/ip/hotspot)")
    get_p.add_argument("path", help="RCI tree path (e.g. show/system, show/interface, ip/hotspot)")

    # 2. RCI POST
    post_p = subparsers.add_parser("post", help="Mutate RCI configuration branch via POST")
    post_p.add_argument("path", nargs="?", default="", help="RCI tree path (leave empty for root)")
    post_p.add_argument("data", nargs="?", help="JSON payload string (or pass via stdin)")

    # 3. RCI CLI command
    cmd_p = subparsers.add_parser("cmd", help="Execute native Keenetic CLI command via RCI parser")
    cmd_p.add_argument("cli_command", nargs="+", help="CLI command string (e.g. 'show ip hotspot')")

    # 4. High-level shortcuts
    subparsers.add_parser("info", help="Summary of router status and system details")

    hosts_p = subparsers.add_parser("hosts", help="List connected hotspot clients")
    hosts_p.add_argument("--active", "-a", action="store_true", help="Filter active devices only")
    hosts_p.add_argument("--interface", "-i", help="Filter by network interface (e.g. Bridge0, Bridge2)")
    hosts_p.add_argument("--subnet", "-s", help="Filter by IP subnet or prefix (e.g. 192.168.1.0/24 or 192.168.1.)")

    wifi_p = subparsers.add_parser("wifi", help="Inspect connected Wi-Fi stations and signal metrics")

    diag_p = subparsers.add_parser(
        "diag",
        aliases=["doctor", "diagnose"],
        help="Run comprehensive automated network health check",
    )
    diag_p.add_argument(
        "--hot", "--fast",
        dest="hot",
        action="store_true",
        help="Hot cadence: check only acute issues (liveness, WAN, DNS, flapping) ignoring posture/chronic",
    )
    diag_p.add_argument(
        "--cadence",
        choices=["hot", "cold", "all"],
        default="all",
        help="Execution cadence: hot (acute only), cold (deep posture/chronic), all (unfiltered; default)",
    )
    diag_p.add_argument(
        "-q", "--quiet",
        dest="quiet",
        action="store_true",
        help="Silent mode: zero output and exit 0 if healthy, exception-only output if issues found",
    )
    diag_p.add_argument(
        "--mute",
        metavar="CODE",
        help="Temporarily mute an issue code (e.g. TELNET_ACTIVE or CONNTRACK_UNREPLIED)",
    )
    diag_p.add_argument(
        "--unmute",
        metavar="CODE",
        help="Remove temporary mute on an issue code",
    )
    diag_p.add_argument(
        "--ttl",
        default="4h",
        help="TTL duration for mute (e.g. 30m, 4h, 1d; default: 4h)",
    )
    diag_p.add_argument(
        "--reason",
        default="",
        help="Reason for muting the issue",
    )

    backup_p = subparsers.add_parser("backup", help="Download current running-config to file")
    backup_p.add_argument("-o", "--output", help="Destination file path")

    save_p = subparsers.add_parser("save", help="Commit running-config to flash (system configuration save)")
    save_p.add_argument("--yes", "-y", action="store_true", help="Bypass confirmation prompt")

    ifaces_p = subparsers.add_parser("interfaces", help="List network interfaces and their status")
    ifaces_p.add_argument("--active", "-a", action="store_true", help="Filter active / up interfaces only")
    ifaces_p.add_argument(
        "--type", "-t",
        help="Filter by interface type (e.g. wireguard, bridge, vlan, ethernet)",
    )

    subparsers.add_parser("routes", help="Show active routing table")


    conntrack_p = subparsers.add_parser(
        "conntrack",
        help="Inspect connection tracking (NAT/conntrack) table and dead connections",
    )
    conntrack_p.add_argument(
        "--unreplied",
        "-U",
        action="store_true",
        help="Filter connections that received no response (packets-out == 0)",
    )
    conntrack_p.add_argument(
        "--group",
        "-g",
        action="store_true",
        help="Group unreplied connections by destination target",
    )
    conntrack_p.add_argument(
        "--proto",
        "-P",
        choices=["all", "tcp", "udp", "icmp"],
        default="all",
        help="Filter by protocol (default: all)",
    )
    conntrack_p.add_argument(
        "--src",
        "-s",
        help="Filter by source IP address",
    )
    conntrack_p.add_argument(
        "--dst",
        "-d",
        help="Filter by destination IP address",
    )
    conntrack_p.add_argument(
        "--include-broadcast",
        "-b",
        action="store_true",
        help="Include multicast and broadcast packets in unreplied output",
    )
    conntrack_p.add_argument(
        "--no-resolve",
        action="store_true",
        help="Disable resolving IP addresses to device hostnames",
    )
    conntrack_p.add_argument(
        "-n",
        "--limit",
        type=int,
        default=100,
        help="Maximum number of connections to display (default: 100, 0 for unlimited)",
    )

    log_p = subparsers.add_parser("log", help="Display router system event log")
    log_p.add_argument("-n", "--lines", type=int, default=50, help="Number of log entries to show (default: 50, 0 for all)")
    log_p.add_argument("-l", "--level", help="Filter by minimum severity (debug, info, notice, warning, error, critical)")
    log_p.add_argument("-s", "--service", "--ident", dest="service", help="Filter by service / daemon (e.g. ndm, ndhcps, wpa_supplicant)")
    log_p.add_argument("-g", "--grep", help="Filter log messages containing text")

    reboot_p = subparsers.add_parser("reboot", help="Reboot the router (system reboot)")
    reboot_p.add_argument("--yes", "-y", action="store_true", help="Bypass confirmation prompt")

    # services
    services_p = subparsers.add_parser(
        "services",
        help="Inspect router management daemons and network services (SSH, Telnet, Web, SSTP, etc.)",
    )
    services_p.add_argument(
        "--all", "-a",
        action="store_true",
        help="Include low-level background network daemons (DHCP, DNS proxy, NTP, mDNS, UPnP)",
    )
    services_p.add_argument(
        "--management", "-m",
        action="store_true",
        help="Show only remote management and access daemons (HTTP, SSH, Telnet, SSTP)",
    )

    # capabilities
    subparsers.add_parser("capabilities", help="Inspect router capabilities (AmneziaWG, routing, OPKG)")

    # components
    comp_p = subparsers.add_parser("components", help="Inspect and manage KeeneticOS system components")
    comp_p.add_argument("--installed", "-i", action="store_true", help="Show only installed components")
    comp_p.add_argument("--available", "-a", action="store_true", help="Show only available components to install")
    comp_p.add_argument("--group", "-g", help="Filter by component group (e.g. Networking, Storage)")
    comp_p.add_argument("--channel", "-c", default="", help="Update channel (e.g. stable, preview, draft)")

    comp_sub = comp_p.add_subparsers(dest="components_action", required=False)

    comp_list_p = comp_sub.add_parser("list", help="List system components")
    comp_list_p.add_argument("--installed", "-i", action="store_true", help="Show only installed components")
    comp_list_p.add_argument("--available", "-a", action="store_true", help="Show only available components to install")
    comp_list_p.add_argument("--group", "-g", help="Filter by component group (e.g. Networking, Storage)")
    comp_list_p.add_argument("--channel", "-c", default="", help="Update channel (e.g. stable, preview, draft)")

    comp_search_p = comp_sub.add_parser("search", help="Search components by name or description")
    comp_search_p.add_argument("query", help="Search keyword")
    comp_search_p.add_argument("--channel", "-c", default="", help="Update channel (e.g. stable, preview, draft)")

    comp_inst_p = comp_sub.add_parser("add", aliases=["install"], help="Queue component for addition / installation")
    comp_inst_p.add_argument("component_name", help="Component name (e.g. wireguard, zerotier)")
    comp_inst_p.add_argument("--commit", action="store_true", help="Apply changes immediately (triggers router reboot)")
    comp_inst_p.add_argument("-y", "--yes", action="store_true", help="Bypass reboot confirmation prompt")

    comp_rem_p = comp_sub.add_parser("remove", aliases=["rm", "del"], help="Queue component for removal")
    comp_rem_p.add_argument("component_name", help="Component name (e.g. tor, dlna)")
    comp_rem_p.add_argument("--commit", action="store_true", help="Apply changes immediately (triggers router reboot)")
    comp_rem_p.add_argument("-y", "--yes", action="store_true", help="Bypass reboot confirmation prompt")

    comp_commit_p = comp_sub.add_parser("commit", help="Commit component changes (rebuilds firmware and reboots)")
    comp_commit_p.add_argument("-y", "--yes", action="store_true", help="Bypass reboot confirmation prompt")

    comp_check_p = comp_sub.add_parser("check-update", help="Check available firmware updates across channels")

    # update / upgrade (firmware channels & update status)
    upd_p = subparsers.add_parser("update", aliases=["upgrade"], help="Inspect firmware release channels or apply updates")
    upd_p.add_argument("--check", action="store_true", help="Check channels and available updates")
    upd_p.add_argument("--commit", "--apply", dest="apply", action="store_true", help="Commit pending component changes or trigger OS update and reboot")
    upd_p.add_argument("-y", "--yes", action="store_true", help="Bypass reboot confirmation prompt")

    # client (DHCP host management)
    client_p = subparsers.add_parser("client", help="Manage DHCP clients, static reservations, and policy assignments")
    client_sub = client_p.add_subparsers(dest="client_action", required=False)

    client_list_p = client_sub.add_parser("list", help="List registered and connected clients")
    client_list_p.add_argument("--active", "-a", action="store_true", help="Filter active devices only")

    client_reg_p = client_sub.add_parser("register", help="Register a host with static IP and policy")
    client_reg_p.add_argument("mac", help="Device MAC address")
    client_reg_p.add_argument("--name", "-n", help="Friendly device name")
    client_reg_p.add_argument("--ip", help="Static DHCP IP reservation")
    client_reg_p.add_argument("--policy", "-p", help="Routing policy name to assign (e.g. Policy1)")

    client_unreg_p = client_sub.add_parser("unregister", help="Unregister a host and clear static DHCP reservation")
    client_unreg_p.add_argument("mac", help="Device MAC address")

    client_pol_p = client_sub.add_parser("set-policy", help="Assign or unassign a device to a routing policy")
    client_pol_p.add_argument("target", help="Device MAC or IP address")
    client_pol_p.add_argument("policy", help="Policy name (or 'Main' / 'none' to reset)")

    # policy (routing policies)
    policy_p = subparsers.add_parser("policy", help="Manage multi-WAN routing policies and interface priorities")
    policy_sub = policy_p.add_subparsers(dest="policy_action", required=False)

    policy_list_p = policy_sub.add_parser("list", help="List routing policies, interface priority order, and assigned clients")
    policy_list_p.add_argument("--clients", "-c", action="store_true", help="Display full list of assigned clients")

    policy_create_p = policy_sub.add_parser("create", help="Create a new routing policy")
    policy_create_p.add_argument("name", help="Policy identifier (e.g. Policy1, VPN-Policy)")
    policy_create_p.add_argument("--description", "-d", default="", help="Human-readable policy description")

    policy_del_p = policy_sub.add_parser("delete", help="Delete a routing policy")
    policy_del_p.add_argument("name", help="Policy identifier to delete")

    policy_enable_p = policy_sub.add_parser(
        "enable",
        aliases=["permit"],
        help="Enable/check interface in a routing policy (permit global)",
    )
    policy_enable_p.add_argument("policy", help="Policy identifier")
    policy_enable_p.add_argument("interface", help="Interface name (e.g. Wireguard0, FastEthernet0/Vlan2)")

    policy_disable_p = policy_sub.add_parser(
        "disable",
        aliases=["deny"],
        help="Disable/uncheck interface in a routing policy (no permit global)",
    )
    policy_disable_p.add_argument("policy", help="Policy identifier")
    policy_disable_p.add_argument("interface", help="Interface name to disable")

    policy_set_ifaces_p = policy_sub.add_parser("set-interfaces", help="Set ordered list of interfaces for policy (primary -> backup)")
    policy_set_ifaces_p.add_argument("policy", help="Policy identifier")
    policy_set_ifaces_p.add_argument("interfaces", nargs="+", help="Ordered interface names from highest to lowest priority")

    # interface (WireGuard & network operations)
    iface_cmd_p = subparsers.add_parser("interface", help="Manage router network interfaces")
    iface_sub = iface_cmd_p.add_subparsers(dest="interface_action", required=False)

    wg_p = iface_sub.add_parser("wg", help="WireGuard / AmneziaWG interface operations")
    wg_sub = wg_p.add_subparsers(dest="wg_action", required=False)

    wg_sub.add_parser("list", help="List WireGuard / AmneziaWG interfaces, peers, and status")
    wg_import_p = wg_sub.add_parser("import", help="Import standard WireGuard / AmneziaWG .conf file")
    wg_import_p.add_argument("config_file", help="Path to .conf file (or '-' for stdin)")
    wg_import_p.add_argument("--name", help="Interface name (e.g. Wireguard0, defaults to next free)")
    wg_import_p.add_argument("--description", "-d", default="", help="Interface description")
    wg_import_p.add_argument("--down", action="store_true", help="Do not bring interface up immediately")

    # top-level wg shortcut
    wg_top_p = subparsers.add_parser(
        "wg",
        help="Inspect and list WireGuard / AmneziaWG interfaces, peers, and status (shortcut for 'interface wg')",
    )
    wg_top_sub = wg_top_p.add_subparsers(dest="wg_action", required=False)
    wg_top_sub.add_parser("list", help="List WireGuard / AmneziaWG interfaces, peers, and status")
    wg_top_import_p = wg_top_sub.add_parser("import", help="Import standard WireGuard / AmneziaWG .conf file")
    wg_top_import_p.add_argument("config_file", help="Path to .conf file (or '-' for stdin)")
    wg_top_import_p.add_argument("--name", help="Interface name (e.g. Wireguard0, defaults to next free)")
    wg_top_import_p.add_argument("--description", "-d", default="", help="Interface description")
    wg_top_import_p.add_argument("--down", action="store_true", help="Do not bring interface up immediately")

    # ping & traceroute diagnostics
    ping_p = subparsers.add_parser("ping", help="Ping a remote host from the router")
    ping_p.add_argument("target", help="Destination IP or hostname")
    ping_p.add_argument("-c", "--count", type=int, default=3, help="Number of echo requests to send (default: 3)")

    trace_p = subparsers.add_parser("traceroute", help="Traceroute to a remote host from the router")
    trace_p.add_argument("target", help="Destination IP or hostname")

    # pingcheck
    pc_p = subparsers.add_parser("pingcheck", help="Inspect and configure link availability Ping-Check")
    pc_sub = pc_p.add_subparsers(dest="pingcheck_action", required=False)

    pc_sub.add_parser("list", help="List ping-check profiles and status")

    # Interface attachment / detachment
    pc_att_p = pc_sub.add_parser("attach", help="Attach a ping-check profile to an interface")
    pc_att_p.add_argument("interface", help="Interface name (e.g. Wireguard1, GigabitEthernet1)")
    pc_att_p.add_argument("profile", help="Profile name to attach (e.g. pool, default)")

    pc_det_p = pc_sub.add_parser("detach", help="Detach ping-check from an interface")
    pc_det_p.add_argument("interface", help="Interface name")

    pc_set_p = pc_sub.add_parser("set", help="Configure ping-check on an interface (legacy / convenience)")
    pc_set_p.add_argument("interface", help="Interface name (e.g. Wireguard0, FastEthernet0/Vlan2)")
    pc_set_p.add_argument("--target", "-t", help="Target IP or hostname to probe")
    pc_set_p.add_argument("--profile", "-p", default="default", help="Profile name (default: 'default')")

    pc_dis_p = pc_sub.add_parser("disable", help="Disable ping-check on an interface (alias for detach)")
    pc_dis_p.add_argument("interface", help="Interface name")

    # Profile CRUD management
    pc_prof_p = pc_sub.add_parser("profile", help="Manage ping-check profiles (list, set, delete)")
    pc_prof_sub = pc_prof_p.add_subparsers(dest="profile_action", required=False)

    pc_prof_sub.add_parser("list", help="List ping-check profiles")

    pc_prof_set_p = pc_prof_sub.add_parser("set", help="Create or update a ping-check profile")
    pc_prof_set_p.add_argument("name", help="Profile name (e.g. pool, viabtc, direct)")
    pc_prof_set_p.add_argument("--target", "-t", required=True, help="Target IP or hostname to probe (comma-separated for multiple)")
    pc_prof_set_p.add_argument("--mode", "-m", choices=["icmp", "connect", "dns"], default="icmp", help="Check mode (default: icmp)")
    pc_prof_set_p.add_argument("--port", "-p", type=int, default=None, help="TCP port (required for connect mode, e.g. 443)")
    pc_prof_set_p.add_argument("--interval", "-i", type=int, default=5, help="Probe interval in seconds (default: 5)")
    pc_prof_set_p.add_argument("--fails", "-f", type=int, default=3, help="Max fails before link declared down (default: 3)")

    pc_prof_del_p = pc_prof_sub.add_parser("delete", help="Delete a ping-check profile")
    pc_prof_del_p.add_argument("name", help="Profile name to delete")

    # skill (manage agent skill)
    skill_p = subparsers.add_parser("skill", help="Inspect and install agent skill for keentool")
    skill_sub = skill_p.add_subparsers(dest="skill_action", required=False)

    skill_show_p = skill_sub.add_parser("show", help="Display SKILL.md content")

    skill_inst_p = skill_sub.add_parser("install", help="Install SKILL.md into agent environments")
    skill_inst_p.add_argument("--dir", type=Path, default=None, help="Custom installation target directory")
    skill_inst_p.add_argument(
        "--target",
        choices=["gemini", "claude", "agents", "all"],
        default="all",
        help="Target agent environments",
    )

    # router (manage router profiles and targets)
    router_p = subparsers.add_parser("router", aliases=["profile"], help="Manage router profiles and targets")
    router_sub = router_p.add_subparsers(dest="router_action", required=False)

    router_list_p = router_sub.add_parser("list", help="List registered router profiles")

    router_use_p = router_sub.add_parser("use", help="Switch active default router profile")
    router_use_p.add_argument("target", help="Router profile name or alias to activate")

    router_add_p = router_sub.add_parser("add", help="Add or update a router profile")
    router_add_p.add_argument("name", help="Profile name (e.g. site-110, relay)")
    router_add_p.add_argument("target_host", nargs="?", default=None, help="Router IP, domain, or URL")
    router_add_p.add_argument("--aliases", "-a", default="", help="Comma-separated aliases (e.g. 110,10.110)")
    router_add_p.add_argument("--description", "-d", default="", help="Profile description")
    router_add_p.add_argument("--active", action="store_true", help="Set as active profile immediately")

    router_rm_p = router_sub.add_parser("remove", aliases=["rm"], help="Remove a router profile")
    router_rm_p.add_argument("name", help="Profile name to remove")

    # schema (machine-readable command map & projection fields for AI agents)
    subparsers.add_parser(
        "schema",
        help="Output machine-readable JSON schema of all commands and projection fields for AI agents",
    )

    return parser


KEEN_PROJECTION_MAP: dict[str, list[str]] = {
    "diag": [
        "status", "target", "version", "latency_ms", "uptime_seconds",
        "checks.ping.status", "checks.auth.status", "checks.wan.status", "checks.dns.status", "issues"
    ],
    "doctor": [
        "status", "target", "version", "latency_ms", "uptime_seconds",
        "checks.ping.status", "checks.auth.status", "checks.wan.status", "checks.dns.status", "issues"
    ],
    "interfaces list": [
        "name", "type", "description", "connected", "state", "ip", "mask", "mac"
    ],
    "devices list": [
        "mac", "ip", "name", "hostname", "interface", "active", "rxbytes", "txbytes"
    ],
    "routes list": [
        "destination", "mask", "gateway", "interface", "metric", "source"
    ],
    "vlan list": [
        "id", "name", "interface", "state"
    ],
    "hotspot list": [
        "mac", "ip", "name", "rx_bytes", "tx_bytes", "uptime"
    ],
    "pingcheck list": [
        "interface", "target", "profile", "status", "success_ratio", "last_check"
    ],
    "router list": [
        "name", "host", "user", "active", "aliases", "description"
    ],
}


def main() -> None:
    global _CURRENT_FIELDS, _UNMASK
    _load_env_file()
    parser = build_parser()
    normalized_argv = _normalize_argv(sys.argv[1:])
    args = parser.parse_args(normalized_argv)
    _CURRENT_FIELDS = getattr(args, "fields", None)
    _UNMASK = getattr(args, "unmask", False)

    registry = DeviceRegistry(service="keentool")
    _bootstrap_default_registry(registry)

    # Passive skill hint for AI coding agents
    if args.command not in ("skill", "schema", "router", "profile"):
        hint = check_skill_hint(app_name="keentool", app_command="keentool", app_version="0.2.0")
        if hint and not getattr(args, "quiet", False):
            print(hint, file=sys.stderr)

    # Handle built-in schema subcommand without connecting to router
    if args.command == "schema":
        schema_data = introspect_parser(
            parser,
            app_name="keentool",
            app_alias="kt",
            version="0.2.0",
            description="Lightweight, zero-daemon control plane CLI and agent skill for Keenetic routers",
            projection_map=KEEN_PROJECTION_MAP,
            global_options=[
                {"name": "--json", "takesValue": False, "description": "Force dense JSON output format"},
                {"name": "--fields", "takesValue": True, "description": "Dot-notation GraphQL-style field projection (e.g. interfaces.name,interfaces.ip)"},
                {"name": "-q", "short": "-q", "takesValue": False, "description": "Rule of Silence quiet mode (0 output on nominal)"},
                {"name": "--router", "short": "-R", "takesValue": True, "description": "Select saved router profile or @alias"},
                {"name": "--host", "short": "-H", "takesValue": True, "description": "Override router Host IP/domain"},
                {"name": "--user", "short": "-u", "takesValue": True, "description": "Override router username"},
            ],
        )
        _output(schema_data, raw_json=True)
        return

    # Handle built-in skill subcommand without connecting to router
    if args.command == "skill":
        skill_path = Path(__file__).resolve().parents[2] / "skills" / "keentool" / "SKILL.md"
        if not skill_path.is_file():
            skill_path = Path.cwd() / "skills" / "keentool" / "SKILL.md"
        content = skill_path.read_text(encoding="utf-8") if skill_path.is_file() else "# keentool\n"
        action = getattr(args, "skill_action", None) or "show"
        if action == "show":
            if args.json:
                _output({"name": "keentool", "content": content}, raw_json=True)
            else:
                print(content.rstrip())
        elif action == "install":
            targets = None if getattr(args, "target", "all") == "all" else [getattr(args, "target", "all")]
            written = install_skill(
                app_name="keentool",
                version="0.2.0",
                skill_content=content,
                targets=targets,
                custom_dir=getattr(args, "dir", None),
            )
            written_str = [str(p) for p in written]
            if args.json:
                _output({"name": "keentool", "version": "0.2.0", "installed": written_str}, raw_json=True)
            else:
                print(f"keentool skill installed to: {', '.join(written_str)}", file=sys.stderr)
        return

    # Handle built-in router subcommand without connecting to router
    if args.command in ("router", "profile"):
        action = getattr(args, "router_action", None) or "list"
        if action == "list":
            profiles = registry.list()
            if args.json or not sys.stdout.isatty():
                _output(profiles, raw_json=True)
            else:
                _format_router_table(profiles, is_tty=True)
        elif action == "use":
            try:
                prof = registry.set_active(args.target)
                if args.json:
                    _output({"active": prof.name, "host": prof.host}, raw_json=True)
                else:
                    print(f"Active router set to: {prof.name} ({prof.host})", file=sys.stderr)
            except Exception as e:
                print(f"Error: {e}", file=sys.stderr)
                sys.exit(ExitCode.VALIDATION_ERROR)
        elif action == "add":
            host_val = getattr(args, "target_host", None) or getattr(args, "host", None)
            if not host_val:
                print("Error: Router host is required (e.g. 'keen router add site-110 10.110.1.1')", file=sys.stderr)
                sys.exit(ExitCode.VALIDATION_ERROR)
            aliases = [a.strip() for a in args.aliases.split(",") if a.strip()]
            user_val = getattr(args, "user", None) or "admin"
            new_prof = DeviceProfile(
                name=args.name,
                host=host_val,
                user=user_val,
                description=args.description,
                aliases=aliases,
            )
            registry.add(new_prof, make_active=args.active)
            if args.json:
                _output(new_prof.to_dict(), raw_json=True)
            else:
                print(f"Router profile '{args.name}' ({host_val}) registered.", file=sys.stderr)
        elif action in ("remove", "rm"):
            removed = registry.remove(args.name)
            if not removed:
                print(f"Error: Router profile '{args.name}' not found.", file=sys.stderr)
                sys.exit(ExitCode.NOT_FOUND)
            if args.json:
                _output({"removed": args.name}, raw_json=True)
            else:
                print(f"Router profile '{args.name}' removed.", file=sys.stderr)
        return

    # Target router resolution
    target_query = getattr(args, "router", None) or getattr(args, "host", None)
    target_prof = registry.resolve(target_query)

    effective_host = (
        getattr(args, "host", None)
        or (target_prof.host if target_prof else None)
        or os.getenv("KEENETIC_HOST")
        or "192.168.1.1"
    )
    effective_user = (
        getattr(args, "user", None)
        or (target_prof.user if target_prof else None)
        or os.getenv("KEENETIC_USER")
        or "admin"
    )
    effective_ssl = getattr(args, "ssl", False) or (target_prof.ssl if target_prof and target_prof.ssl is not None else False)

    if args.password_stdin:
        password = sys.stdin.readline().strip()
    elif args.ask_pass:
        import getpass

        if sys.stdin.isatty():
            password = getpass.getpass(f"Password for {effective_user}@{effective_host}: ")
        else:
            print("Error: -p/--ask-pass requires an interactive terminal", file=sys.stderr)
            sys.exit(1)
    else:
        password = os.getenv("KEENETIC_PASSWORD", "")
        if not password:
            creds = Credentials(service="keentool", env_var="KEENETIC_PASSWORD")
            password = (
                creds.get(f"{effective_user}@{effective_host}")
                or (creds.get(target_prof.name) if target_prof else None)
                or creds.get(effective_user)
                or ""
            )

    client = KeeneticClient(
        host=effective_host,
        user=effective_user,
        password=password,
        ssl=effective_ssl,
        timeout=args.timeout,
    )

    try:
        if args.command == "get":
            res = client.get(args.path)
            _output(res, raw_json=args.json)

        elif args.command == "post":
            raw_payload = args.data
            if raw_payload is None and not sys.stdin.isatty():
                raw_payload = sys.stdin.read().strip()

            if not raw_payload:
                print("Error: POST requires a JSON payload", file=sys.stderr)
                sys.exit(1)

            try:
                payload = json.loads(raw_payload)
            except json.JSONDecodeError as err:
                print(f"Error: Invalid JSON payload: {err}", file=sys.stderr)
                sys.exit(1)

            try:
                assert_no_redacted(payload, operation=f"rci post {args.path}")
            except (ToolError, ValueError) as err:
                print(f"Error: {err}", file=sys.stderr)
                sys.exit(ExitCode.VALIDATION_ERROR)

            res = client.post(args.path, data=payload)
            _output(res, raw_json=args.json)

        elif args.command == "cmd":
            full_cmd = " ".join(args.cli_command)
            try:
                assert_no_redacted(full_cmd, operation="rci cmd")
            except (ToolError, ValueError) as err:
                print(f"Error: {err}", file=sys.stderr)
                sys.exit(ExitCode.VALIDATION_ERROR)
            res = client.cmd(full_cmd)
            _output(res, raw_json=args.json)

        elif args.command == "info":
            sys_info = client.get("show/system")
            ver_info = client.get("show/version")
            net_info = client.get("show/internet/status")
            mgmt_active: list[str] = []
            try:
                svcs = client.get_services()
                mgmt_active = [
                    s["name"] for s in svcs
                    if s.get("enabled") and s.get("category") in ("management", "vpn")
                ]
            except Exception:
                pass
            summary = {
                "_target": {
                    "profile": target_prof.name if target_prof else None,
                    "host": client.host,
                    "user": client.user,
                },
                "model": ver_info.get("model"),
                "release": ver_info.get("release"),
                "device_name": ver_info.get("device"),
                "uptime": sys_info.get("uptime"),
                "cpuload": sys_info.get("cpuload"),
                "memory": sys_info.get("memory"),
                "internet": net_info.get("internet", False),
                "gateway": net_info.get("gateway", {}).get("interface"),
                "mgmt_services": mgmt_active,
            }
            _output(summary, raw_json=args.json)

        elif args.command == "hosts":
            hosts = client.get_hosts(
                active_only=args.active,
                interface=args.interface,
                subnet=args.subnet,
            )
            if args.json or not sys.stdout.isatty():
                _output(hosts, raw_json=True)
            else:
                _format_hosts_table(hosts, is_tty=True)

        elif args.command == "wifi":
            stations = client.get_wifi_associations()
            if args.json or not sys.stdout.isatty():
                _output(stations, raw_json=True)
            else:
                _format_wifi_table(stations, is_tty=True)

        elif args.command in ("diag", "doctor", "diagnose"):
            supp_mgr = SuppressionManager(service="keentool")
            target_key = target_prof.name if target_prof else client.host

            if getattr(args, "mute", None):
                ttl_sec = parse_duration_sec(args.ttl)
                fp = f"{target_key}:{args.mute}" if ":" not in args.mute else args.mute
                supp = supp_mgr.mute(fp, ttl_sec, reason=args.reason or "Manually muted via CLI")
                print(f"Muted '{fp}' for {args.ttl} (expires at {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(supp.expires_at))}).")
                sys.exit(0)

            if getattr(args, "unmute", None):
                fp = f"{target_key}:{args.unmute}" if ":" not in args.unmute else args.unmute
                if supp_mgr.unmute(fp) or supp_mgr.unmute(args.unmute):
                    print(f"Unmuted '{args.unmute}'.")
                else:
                    print(f"Suppression for '{args.unmute}' not found.")
                sys.exit(0)

            cadence = "hot" if getattr(args, "hot", False) else getattr(args, "cadence", "all")
            quiet_mode = getattr(args, "quiet", False)

            diag = client.diagnose()
            diag["_target"] = {
                "profile": target_prof.name if target_prof else None,
                "host": client.host,
                "user": client.user,
            }

            raw_issues = diag.get("issues", [])
            for iss in raw_issues:
                if not iss.get("target"):
                    iss["target"] = target_key

            # Reconcile suppressions (auto-clear healed suppressions on cold/all cadence)
            _, healed_supps = supp_mgr.reconcile(
                raw_issues,
                inspected_targets=[target_key],
                auto_clear=(cadence != "hot"),
            )

            # Partition into active and suppressed
            active_issues, suppressed_issues = supp_mgr.partition(raw_issues)

            # Filter active issues by cadence
            effective_issues = filter_issues_by_cadence(active_issues, cadence=cadence)

            # Recalculate status based on effective issues
            if any(i.get("severity") == "critical" for i in effective_issues):
                effective_status = "critical"
            elif any(i.get("severity") == "warning" for i in effective_issues):
                effective_status = "warning"
            else:
                effective_status = "ok"

            diag["status"] = effective_status
            diag["issues"] = effective_issues
            diag["suppressed_issues"] = suppressed_issues
            if healed_supps:
                diag["auto_cleared_suppressions"] = [
                    {
                        "fingerprint": s.fingerprint,
                        "reason": s.reason,
                    }
                    for s in healed_supps
                ]

            is_healthy = effective_status == "ok"
            exit_code = ExitCode.PROVIDER_ERROR if effective_status == "critical" else (1 if effective_status == "warning" else 0)

            if quiet_mode:
                if is_healthy:
                    # RULE OF SILENCE: zero output, exit 0
                    sys.exit(0)
                else:
                    # Exception-only output
                    if args.json:
                        _output(diag, raw_json=True)
                    else:
                        _format_diag_report(diag, is_tty=True)
                    sys.exit(exit_code)

            if args.json or not sys.stdout.isatty():
                _output(diag, raw_json=True)
            else:
                _format_diag_report(diag, is_tty=True)

            if effective_status == "critical":
                sys.exit(ExitCode.PROVIDER_ERROR)
            elif effective_status == "warning":
                sys.exit(1)


        elif args.command == "backup":
            path = client.backup(destination=args.output)
            if args.json:
                _output({"backup_file": str(path)}, raw_json=True)
            else:
                print(f"Backup saved to: {path}")

        elif args.command == "save":
            if not args.yes and sys.stdin.isatty():
                ans = input("Save running configuration to router flash? [y/N]: ").strip().lower()
                if ans not in ("y", "yes"):
                    print("Aborted.")
                    sys.exit(0)

            res = client.save_config()
            _output(res, raw_json=args.json)

        elif args.command == "interfaces":
            res = client.get_interfaces(
                active_only=args.active,
                type_filter=getattr(args, "type", None),
            )
            if args.json or not sys.stdout.isatty():
                _output(res, raw_json=True)
            else:
                _format_interfaces_table(res, is_tty=True)

        elif args.command == "routes":
            res = client.get_routes()
            _output(res, raw_json=args.json)

        elif args.command == "conntrack":
            conns = client.get_conntrack(
                unreplied_only=args.unreplied,
                proto=args.proto,
                include_broadcast=args.include_broadcast,
                resolve_names=not args.no_resolve,
                src=args.src,
                dst=args.dst,
                limit=args.limit,
            )
            if args.group:
                grouped = group_unreplied_conntrack(conns)
                if args.json:
                    _output(grouped, raw_json=True)
                else:
                    _format_conntrack_grouped(grouped, is_tty=sys.stdout.isatty())
            else:
                if args.json:
                    _output(conns, raw_json=True)
                else:
                    _format_conntrack_table(conns, unreplied_only=args.unreplied, is_tty=sys.stdout.isatty())

        elif args.command == "log":
            logs = client.get_log(
                lines=args.lines,
                level=args.level,
                service=args.service,
                grep=args.grep,
            )
            if args.json:
                _output(logs, raw_json=True)
            else:
                is_tty = sys.stdout.isatty()
                for entry in logs:
                    print(_format_log_line(entry, is_tty=is_tty))

        elif args.command == "reboot":
            if not args.yes and sys.stdin.isatty():
                ans = input("Are you sure you want to REBOOT the router? [y/N]: ").strip().lower()
                if ans not in ("y", "yes"):
                    print("Aborted.")
                    sys.exit(0)

            client.reboot()
            _output({"status": "rebooting", "message": "Router is rebooting..."}, raw_json=args.json)

        elif args.command == "capabilities":
            caps = client.get_capabilities()
            if args.json or not sys.stdout.isatty():
                _output(caps, raw_json=True)
            else:
                _format_capabilities_report(caps, is_tty=True)

        elif args.command == "services":
            svcs = client.get_services(
                management_only=args.management,
                all_services=args.all,
            )
            if args.json or not sys.stdout.isatty():
                _output(svcs, raw_json=True)
            else:
                _format_services_table(svcs, is_tty=True)

        elif args.command == "components":
            action = getattr(args, "components_action", None) or "list"

            if action == "list":
                installed = getattr(args, "installed", False)
                available = getattr(args, "available", False)
                grp = getattr(args, "group", None)
                chn = getattr(args, "channel", "")
                comps = client.get_components(
                    channel=chn,
                    installed_only=installed,
                    available_only=available,
                    group=grp,
                )
                if args.json or not sys.stdout.isatty():
                    _output(comps, raw_json=True)
                else:
                    _format_components_table(comps, is_tty=True)

            elif action == "search":
                chn = getattr(args, "channel", "")
                comps = client.get_components(
                    channel=chn,
                    search_query=args.query,
                )
                if args.json or not sys.stdout.isatty():
                    _output(comps, raw_json=True)
                else:
                    _format_components_table(comps, is_tty=True)

            elif action in ("add", "install"):
                client.install_component(args.component_name)
                if not args.commit:
                    if args.json:
                        _output({"status": "queued", "action": "add", "component": args.component_name}, raw_json=True)
                    else:
                        print(f"Component '{args.component_name}' queued for addition.")
                        print("Run 'keentool update --commit' or 'keentool components commit' to build firmware and apply (warning: router will reboot).")
                else:
                    if not args.yes and sys.stdin.isatty():
                        ans = input(f"Warning: adding '{args.component_name}' and committing will REBOOT the router (~2-3 min downtime). Proceed? [y/N]: ").strip().lower()
                        if ans not in ("y", "yes"):
                            print("Aborted commit. Component remains queued.")
                            sys.exit(0)
                    commit_res = client.commit_components()
                    if args.json:
                        _output({"status": "committing", "component": args.component_name, "result": commit_res}, raw_json=True)
                    else:
                        print(f"Component '{args.component_name}' committed. Router is rebuilding firmware and will reboot.")

            elif action in ("remove", "rm", "del"):
                client.remove_component(args.component_name)
                if not args.commit:
                    if args.json:
                        _output({"status": "queued", "action": "remove", "component": args.component_name}, raw_json=True)
                    else:
                        print(f"Component '{args.component_name}' queued for removal.")
                        print("Run 'keentool update --commit' or 'keentool components commit' to build firmware and apply (warning: router will reboot).")
                else:
                    if not args.yes and sys.stdin.isatty():
                        ans = input(f"Warning: removing '{args.component_name}' and committing will REBOOT the router (~2-3 min downtime). Proceed? [y/N]: ").strip().lower()
                        if ans not in ("y", "yes"):
                            print("Aborted commit. Component remains queued.")
                            sys.exit(0)
                    commit_res = client.commit_components()
                    if args.json:
                        _output({"status": "committing", "component": args.component_name, "result": commit_res}, raw_json=True)
                    else:
                        print(f"Component '{args.component_name}' committed for removal. Router is rebuilding firmware and will reboot.")

            elif action == "commit":
                if not args.yes and sys.stdin.isatty():
                    ans = input("Warning: committing components will request a cloud firmware build and REBOOT the router (~2-3 min downtime). Proceed? [y/N]: ").strip().lower()
                    if ans not in ("y", "yes"):
                        print("Aborted.")
                        sys.exit(0)
                commit_res = client.commit_components()
                if args.json:
                    _output({"status": "committing", "result": commit_res}, raw_json=True)
                else:
                    print("Component changes committed. Router is rebuilding firmware and will reboot.")

            elif action == "check-update":
                upd_status = client.get_update_status()
                if args.json or not sys.stdout.isatty():
                    _output(upd_status, raw_json=True)
                else:
                    _format_update_table(upd_status, is_tty=True)

        elif args.command in ("update", "upgrade"):
            # If user explicitly called 'upgrade' or passed --apply/--commit: trigger commit
            should_apply = getattr(args, "apply", False) or (args.command == "upgrade" and not getattr(args, "check", False))
            if should_apply:
                if not args.yes and sys.stdin.isatty():
                    ans = input("Warning: applying updates / committing components will REBOOT the router (~2-3 min downtime). Proceed? [y/N]: ").strip().lower()
                    if ans not in ("y", "yes"):
                        print("Aborted.")
                        sys.exit(0)
                commit_res = client.commit_components()
                if args.json:
                    _output({"status": "committing", "result": commit_res}, raw_json=True)
                else:
                    print("Firmware update / component commit initiated. Router is building firmware and will reboot.")
            else:
                upd_status = client.get_update_status()
                if args.json or not sys.stdout.isatty():
                    _output(upd_status, raw_json=True)
                else:
                    _format_update_table(upd_status, is_tty=True)

        elif args.command == "client":
            action = getattr(args, "client_action", None) or "list"
            if action == "list":
                hosts = client.get_hosts(active_only=getattr(args, "active", False))
                if args.json or not sys.stdout.isatty():
                    _output(hosts, raw_json=True)
                else:
                    _format_hosts_table(hosts, is_tty=True)
            elif action == "register":
                res = client.register_host(
                    mac=args.mac,
                    name=args.name,
                    ip=args.ip,
                    policy=args.policy,
                )
                _output(res, raw_json=args.json)
            elif action == "unregister":
                res = client.unregister_host(mac=args.mac)
                _output(res, raw_json=args.json)
            elif action == "set-policy":
                res = client.set_host_policy(mac_or_ip=args.target, policy=args.policy)
                _output(res, raw_json=args.json)

        elif args.command == "policy":
            action = getattr(args, "policy_action", None) or "list"
            if action == "list":
                show_clients = getattr(args, "clients", False)
                policies = client.get_policies_summary()
                if args.json or not sys.stdout.isatty():
                    _output(policies, raw_json=True)
                else:
                    _format_policies_table(policies, show_clients=show_clients, is_tty=True)
            elif action == "create":
                res = client.create_policy(name=args.name, description=getattr(args, "description", ""))
                _output(res, raw_json=args.json)
            elif action == "delete":
                res = client.delete_policy(name=args.name)
                _output(res, raw_json=args.json)
            elif action in ("enable", "permit"):
                res = client.policy_enable_interface(policy=args.policy, interface=args.interface)
                _output(res, raw_json=args.json)
            elif action in ("disable", "deny"):
                res = client.policy_disable_interface(policy=args.policy, interface=args.interface)
                _output(res, raw_json=args.json)
            elif action == "set-interfaces":
                res = client.policy_set_interfaces(policy=args.policy, interfaces=args.interfaces)
                _output(res, raw_json=args.json)

        elif args.command in ("interface", "wg"):
            is_wg = args.command == "wg" or getattr(args, "interface_action", None) == "wg"
            if is_wg:
                wg_action = getattr(args, "wg_action", None) or "list"
                if wg_action == "list":
                    res = client.get_wireguard_interfaces()
                    if args.json:
                        _output(res, raw_json=True)
                    else:
                        _format_wireguard_table(res, is_tty=sys.stdout.isatty())
                elif wg_action == "import":
                    cfg_path = args.config_file
                    if cfg_path == "-":
                        content = sys.stdin.read()
                    else:
                        content = Path(cfg_path).read_text(encoding="utf-8")
                    res = client.import_wireguard(
                        conf_content=content,
                        name=args.name,
                        description=getattr(args, "description", ""),
                        up=not args.down,
                    )
                    _output(res, raw_json=args.json)

        elif args.command == "ping":
            res = client.ping_host(host=args.target, count=args.count)
            if args.json or not sys.stdout.isatty():
                _output(res, raw_json=True)
            else:
                print(res["output"])

        elif args.command == "traceroute":
            res = client.traceroute_host(host=args.target)
            if args.json or not sys.stdout.isatty():
                _output(res, raw_json=True)
            else:
                print(res["output"])

        elif args.command == "pingcheck":
            action = getattr(args, "pingcheck_action", None) or "list"
            if action == "list":
                res = client.get_pingcheck()
                if args.json or not sys.stdout.isatty():
                    _output(res, raw_json=True)
                else:
                    _format_pingcheck_table(res, is_tty=True)
            elif action == "attach":
                res = client.attach_pingcheck(interface=args.interface, profile_name=args.profile)
                _output(res, raw_json=args.json)
            elif action == "detach":
                res = client.detach_pingcheck(interface=args.interface)
                _output(res, raw_json=args.json)
            elif action == "set":
                res = client.set_pingcheck(
                    interface=args.interface,
                    profile_name=args.profile,
                    host=args.target,
                )
                _output(res, raw_json=args.json)
            elif action == "disable":
                res = client.detach_pingcheck(interface=args.interface)
                _output(res, raw_json=args.json)
            elif action == "profile":
                prof_action = getattr(args, "profile_action", None) or "list"
                if prof_action == "list":
                    res = client.get_pingcheck()
                    if args.json or not sys.stdout.isatty():
                        _output(res["profiles"], raw_json=True)
                    else:
                        _format_pingcheck_table(res, is_tty=True)
                elif prof_action == "set":
                    hosts = [h.strip() for h in args.target.split(",") if h.strip()]
                    res = client.set_pingcheck_profile(
                        name=args.name,
                        host=hosts,
                        mode=args.mode,
                        port=args.port,
                        interval=args.interval,
                        max_fails=args.fails,
                    )
                    _output(res, raw_json=args.json)
                elif prof_action == "delete":
                    res = client.delete_pingcheck_profile(name=args.name)
                    _output(res, raw_json=args.json)

    except KeeneticError as err:
        _format_error(err, raw_json=args.json)
        from .client import KeeneticAuthError, KeeneticConnectionError
        if isinstance(err, KeeneticAuthError):
            sys.exit(ExitCode.AUTHENTICATION_ERROR)
        if isinstance(err, KeeneticConnectionError):
            sys.exit(ExitCode.NETWORK_ERROR)
        sys.exit(ExitCode.GENERAL_ERROR)
    finally:
        client.close()


if __name__ == "__main__":
    main()
