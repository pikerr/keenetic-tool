---
name: keentool
description: Control, inspect, and configure Keenetic and Netcraze routers via keentool CLI (RCI HTTP API) on-demand. Use for router status, logs, synthetic diagnostic runbooks, VLAN segment isolation, WireGuard, firmware updates, or raw RCI mutations without background daemon overhead.
metadata:
  version: "0.2.0"
---

# Keenetic & Netcraze Router Tool (`keentool`)

Use `keentool` to inspect and manage Keenetic/Netcraze routers over KeeneticOS RCI HTTP API without background daemons.

## Authentication & Multi-Router Profiles

Credentials resolve in cascade: ENV (`KEENETIC_HOST`, `KEENETIC_USER`, `KEENETIC_PASSWORD`, `KEENETIC_SSL`) -> Keyring / `0600` credentials store -> `.env` / `~/.config/keentool/.env`.
- Target any router by `@alias` prefix: `keentool @110 diag --json`, `keentool @relay info --json`.
- Explicit selector: `keentool -R site-110 info --json`.
- Manage registry (`~/.config/keentool/routers.json`): `keentool router list|use|add|rm`.

## Agent Operational Protocol (MANDATORY)

1. **Target Verification** (when a specific router is named):
   `keentool router list --json`
2. **Synthetic Diagnostic & Two-Speed Sentry** (ALWAYS first, before raw RCI calls):
   - `keentool diag --json` (alias `doctor`) — full cold audit (`acute` + `chronic` + `posture`) with automatic reconciliation of healed mutes.
   - `keentool diag --hot --quiet` — L0 Silent Sentry (`acute` only; exit 0 + zero output when nominal).
   - `keentool diag --mute <CODE> --ttl 4h --reason "..."` — temporary TTL suppression.
3. **Dynamic Schema Introspection** (NEVER guess flags or parse `--help`):
   - `keentool schema --json` (or `--fields commands.name,commands.projection_fields`).
4. **Token-Efficient Queries (`--fields`)**:
   - Always project heavy tables: `keentool hosts --json --fields ip,mac,name,active`, `keentool interfaces --json --fields id,ip,state`.
   - *Conntrack rule:* NEVER run unconstrained `keentool conntrack` on >30 clients; use `--unreplied --group` or filter by IP.

## Safety Nets & Guardrails

- **Exit Code 7 (`confirmation_required`)**: Destructive mutations (`reboot`, `save`, `components commit`, `upgrade`, `pingcheck disable`, RCI writes) require `--yes` / `-y`. Without it, stop and ask the user.
- **Exit Code 14 (`outcome_unknown`)**: On timeout/unknown outcome of a mutation, NEVER blind-retry; run an idempotent read (`keentool info --json` or `keentool get show/...`) first.
- **Secret Redaction**: Output secrets are redacted to `[REDACTED]` by default (override only when needed via `--unmask`). Sending `[REDACTED]` back to `post`/`cmd` is blocked with Exit Code 2.

## Progressive Disclosure References

Load on demand only for specialized troubleshooting or complex changes:
- [`references/troubleshoot.md`](references/troubleshoot.md) — routing loops, packet drops, DNS leaks, dead conntrack isolation.
- [`references/safe-changes.md`](references/safe-changes.md) — RCI rollback safeguards, VLAN segments, firmware upgrades.
