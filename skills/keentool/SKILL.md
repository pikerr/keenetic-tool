---
name: keentool
description: Control, inspect, and configure Keenetic routers via keentool CLI (RCI HTTP API) on-demand. Use for router status, logs, synthetic diagnostic runbooks, VLAN segment isolation, or raw RCI mutations without background daemon overhead.
metadata:
  version: "0.2.0"
---

# Keenetic Router Tool (`keentool` / `kt`)

Use `keentool` (alias `kt` / `keen`) to inspect router status, logs, clients, interfaces, and execute configuration changes over KeeneticOS RCI HTTP API without background daemons.

## Authentication, Credentials & Multi-Router Profiles

Credentials resolve in order from environment, local `.env`, or `~/.config/keentool/.env` (with fallback to `~/.config/keenctl/.env`):
- `KEENETIC_HOST`: Router IP, domain, or full URL (default: active profile or `192.168.1.1`).
- `KEENETIC_USER`: Username (`admin` or configured admin user).
- `KEENETIC_PASSWORD`: Password (or prompt via `-p` / `--password-stdin`).
- `KEENETIC_SSL`: Optional boolean (`true`/`false`) to force HTTPS.

### Multi-Router Profiles & Alias Resolution
Manage multiple routers via registry (`~/.config/keentool/routers.json`):
- Target any router by `@alias` prefix directly: `keentool @110 diag`, `keentool @relay info`.
- Explicit router selector: `keentool -R site-110 info` or `keentool --router relay diag`.
- Profile management: `keentool router list`, `keentool router use <name-or-alias>`, `keentool router add <name> <host> [-a alias]`, `keentool router rm <name>`.

---

## Agent Operational Protocol (MANDATORY)

Agents interacting with Keenetic routers MUST adhere to this 4-step lifecycle:

### Step 0: Target Verification
If the user mentions a specific router (e.g. "10.110" or "relay"), verify targets:
```bash
keentool router list --json
# or invoke with alias prefix:
keentool @110 diag --json
```

### Step 1: Parallel Health Diagnostic & Two-Speed Sentry
**DO NOT** manually poke individual RCI endpoints or scrape raw conntrack before running `diag`:
```bash
keentool diag --json                 # Full strategic audit (includes posture & chronic issues)
keentool diag --hot --quiet          # Hot sentry check: acute failures only (WAN, DNS, flapping)
keentool diag --mute <CODE> --ttl 4h # Temporarily mute known issue with auto-expiring TTL
```
- **Hot Ring (`--hot` / `--fast`):** For frequent 1-minute monitoring/sentries — ignores static posture (Telnet, SSL) and long-standing chronic connections, exiting 0 on nominal (Rule of Silence / L0 Sentry).
- **Cold Ring (default `diag`):** Deep inspection for scheduled periodic audits (every 2–6 hours).
- **Known Issue Muting:** `keentool diag --mute CONNTRACK_UNREPLIED --ttl 8h` suppresses alerts during maintenance.
- Canonical alias `doctor` is supported (`keentool doctor --json`).
- Returns structured actionable issues with deterministic exit codes.

### Step 2: Dynamic Schema & Field Introspection
**NEVER guess command flags or parse text `--help`.**  
Inspect the live, machine-readable command tree and available projection fields directly from the binary:
```bash
keentool schema --json
```
The schema provides:
- Complete command tree with `takesValue: boolean` (prevents hallucinating flags like `--yes true`).
- `mutates: boolean` — clearly signals when an operation changes router configuration or state.
- `projection_fields` — available dot-notation paths for GraphQL-style projection.

To inspect specific subsets without burning tokens:
```bash
keentool schema --json --fields commands.name,commands.projection_fields
```

### Step 3: Token-Efficient Queries via Field Projection (`--fields`)
When querying heavy tables (interfaces, devices, routes, vlan), ALWAYS use `--fields` to request only needed keys:
```bash
keentool interfaces list --fields interfaces.name,interfaces.ip,interfaces.state
keentool devices list --fields devices.name,devices.ip,devices.active
```
*Conntrack rule:* **NEVER** run unconstrained `keentool conntrack` on production networks (>30 clients). Use `keentool conntrack --unreplied --group` or filter by specific IP.

---

## Safety Nets & Mutation Guardrails

1. **Human-in-the-Loop Barrier (Exit Code 7: `CONFIRMATION_REQUIRED`)**:
   - Destructive mutations (`reboot`, `components commit`, `pingcheck disable`, RCI `post` / `delete`) strictly require `--yes` / `-y`.
   - Without `-y`, the command aborts with Exit Code 7. Stop and ask the human for confirmation before appending `-y`.
2. **Outcome Unknown (Exit Code 14)**:
   - If a mutation fails with timeout or unknown outcome, **NEVER perform an immediate blind retry**. First execute an idempotent read (`keentool info` or `keentool get show/...`) to verify router state.

---

## Runbooks & Advanced Troubleshooting

For in-depth domain procedures, consult the modular runbooks:
- [`references/troubleshoot.md`](references/troubleshoot.md) — ISP routing loops, packet drops, DNS leakage, and dead connection isolation.
- [`references/safe-changes.md`](references/safe-changes.md) — Rollback safeguards for RCI mutations, VLAN segment isolation, and firmware component upgrades.
