# keenetic-tool (`keentool` / `kt`)

> Lightweight, zero-daemon CLI control plane and agent skill for KeeneticOS routers (RCI HTTP API), implementing the [Agentic Tool Manifest](https://github.com/pikerr/agentic-tool-manifest).

```
       [ o   o ]
    t ───[●]─[●]─── l
```

---

## Why `keentool`?

Traditional MCP (Model Context Protocol) servers for Keenetic run as persistent background daemon processes. While functional, they introduce specific trade-offs for local agentic workflows:
- **Zero Daemon Overhead**: No long-running background processes consuming RAM and idle CPU. `keentool` executes on-demand in milliseconds and exits.
- **Context Window Protection**: Traditional stdio MCP servers inject their entire tool schemas into the AI model's context window on *every conversation turn*, wasting thousands of tokens. `keentool` operates as an on-demand CLI tool with a single, cascaded agent skill.
- **Diagnostic Sentry First (`diag`)**: Fast synthetic health check (<150 tokens) detecting WAN, DNS, dead connections, and log errors before poking deep tables. Canonical alias `doctor` is supported.
- **Strict Security**: Plaintext passwords in command-line arguments are rejected by design (preventing leaks into `ps`, `bash_history`, and process monitors). Passwords can only be provided via interactive prompt (`-p`) or standard input (`--password-stdin`).
- **Resilient Authentication & Protocol Auto-Detection**: Accepts bare domains or IP addresses without URL schemes, automatically detecting and caching HTTP vs HTTPS with zero-overhead sliding session caching in `~/.cache/keentool/` (280s window).
- **Clean Actionable Diagnostics**: Never dumps raw multi-line HTML error pages or low-level socket traces. Outputs clear, colorized errors with troubleshooting hints in TTY mode, and compact structured JSON for machine agents (`--json`).
- **Safe-by-Construction Changes**: All configuration changes apply exclusively to volatile RAM (`running-config`). Permanent flash storage writes (`save`) and reboots (`reboot`) require explicit confirmation (`--yes` / `-y`).

---

## Agent Skills Architecture

`keentool` structures domain knowledge as a **single cascaded skill** using **Progressive Disclosure**:
- **Single Entrypoint**: `skills/keentool/SKILL.md` (<70 lines) provides high-level protocol and stop conditions.
- **Modular References**: Detailed domain runbooks live in `skills/keentool/references/`:
  - `safe-changes.md` — RAM-only rule, automated backups, 5-step checklist.
  - `rci.md` — RCI command tree, syntax discovery via running-config, deletion with `no`.
  - `segments.md` — VLAN subinterfaces, switchport trunking, avoiding web UI invisible bridge traps.
  - `troubleshoot.md` — Structured fault trees (WAN drop, DNS proxy, client policy, Wi-Fi RF).

---

## Installation

Using [uv](https://github.com/astral-sh/uv):

```bash
cd /path/to/keenetic-tool
uv tool install --editable .
```

This installs executable aliases in `~/.local/bin/`:
- `keentool` (primary canonical command)
- `kt` (ultra-short human shortcut)
- `keen` (compatibility alias)

---

## Configuration

Credentials can be passed via environment variables, a local `.env` file, or global `~/.config/keentool/.env`:

```bash
KEENETIC_HOST=your-router.keenetic.pro  # clean domain, IP (192.168.1.1), or full URL
KEENETIC_USER=admin
KEENETIC_PASSWORD=your_secure_password
KEENETIC_SSL=false                      # optional: force HTTPS (default: auto-detect HTTP then HTTPS)
```

---

## Usage

```bash
# Automated health & connectivity audit (primary diagnostic command)
keentool diag                           # Human-friendly report: WAN, DNS, dead conns, flapping, log errors
keentool diag --json                    # Compact structured JSON (low token cost for AI agents)
keentool doctor                         # Canonical alias for diag

# Machine-readable AST schema and direct skill distribution
keentool schema --json                  # Live command tree & projection fields for AI models
keentool skill show                     # View embedded SKILL.md
keentool skill install                  # Auto-install to ~/.gemini, ~/.claude, ~/.agents

# General router health and hardware status
keentool info

# Management daemons & network services (SSH, Telnet, Web UI, SSTP, FTP, Torrent, SMB)
keentool services                       # Human-friendly table of management & app services
keentool services --json                # Machine-readable JSON output

# List connected hotspot clients (filter by active, interface, subnet)
keentool hosts
keentool hosts --active
keentool hosts -i Bridge2               # Filter by interface
keentool hosts -s 192.168.1.0/24         # Filter by subnet

# Wi-Fi stations & wireless metrics (RSSI, speeds, uptime)
keentool wifi

# List network interfaces without JSON payload bloat
keentool interfaces
keentool interfaces --active

# Show active routing table
keentool routes

# Connection tracking (conntrack / NAT) analysis
keentool conntrack                      # Show active connections table
keentool conntrack --unreplied          # Show dead/unresponsive connections (packets-out == 0)
keentool conntrack --unreplied --group  # Group unreplied attempts by destination host/port

# Query any branch in the RCI tree
keentool get show/system
keentool get show/internet/status

# Execute native Keenetic CLI command directly
keentool cmd "show ip hotspot"
keentool cmd "interface Wireguard0 up"

# Mutate configuration via JSON
keentool post ip/hotspot '{"host": {"mac": "aa:bb:cc:dd:ee:ff", "access": "permit"}}'

# Backup running-config to ~/.local/state/keentool/backups/
keentool backup

# Commit running-config to flash (prompts for confirmation)
keentool save
keentool save -y

# Query system event logs (colored on TTY, structured JSON with --json)
keentool log
keentool log -n 20                      # Last 20 entries
keentool log -l error                   # Filter errors & critical events

# Reboot router (prompts for confirmation)
keentool reboot
keentool reboot -y
```

---

## Testing

Run tests with `pytest`:

```bash
uv run pytest
```

---

## License

MIT
