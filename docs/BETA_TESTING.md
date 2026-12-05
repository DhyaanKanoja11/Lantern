# Lantern Public Beta Guide

## 1. Platform Support Matrix

| Platform | Socket & Process Inspection | Docker Correlation | Safe Remediation & Rollback |
|---|---|---|---|
| **Linux** (amd64 / arm64) | Native `/proc/net/tcp*` (root/CAP_NET_ADMIN for all PIDs) | Docker Engine / Compose v2 | Supported |
| **macOS** (Intel / Apple Silicon) | `lsof` / native | Docker Desktop / OrbStack | Supported |
| **Windows** (amd64) | Native `netstat` / `tasklist` | Docker Desktop | Supported |

## 2. Quick Install

```sh
# macOS / Linux (Homebrew)
brew install DhyaanKanoja11/lantern/lantern

# Windows (PowerShell)
irm https://raw.githubusercontent.com/DhyaanKanoja11/Lantern/main/install.ps1 | iex
```

## 3. First-Run Guide (5 Minutes)

1. Run `lantern doctor` to verify OS socket inspection and Docker CLI access.
2. Run `lantern scan` to list active TCP/UDP listeners and their reachability.
3. Copy `examples/beta-homelab/.lantern.yaml` into your Compose directory and run `lantern scan` again to see **Exposure Intent** (`MATCH`, `DRIFT`, `UNKNOWN`).
4. Preview a fix without changing any files: `lantern fix <port> --dry-run`.
5. Apply with explicit approval: `lantern fix <port>` (creates a `.lantern.bak` + `.meta.json` checksum).
6. Roll back anytime: `lantern fix --rollback <backup-file>`.

## 4. Security & Privacy

- **Zero telemetry:** Lantern never phones home or uploads Compose files.
- **Read-only by default:** `scan`, `why`, and `preflight` never modify files or containers.
- **No automatic restarts:** `lantern fix` never restarts containers or edits firewall rules.

## 5. Beta Tester Protocol (5–10 Self-Hosters)

1. Run `lantern doctor` and `lantern scan` on your homelab/VPS.
2. Add a `.lantern.yaml` with 2–3 services (`container-only`, `lan`, `public`).
3. Verify whether detected application profiles and `MATCH`/`DRIFT` findings match your actual setup.
4. Test `lantern fix <port> --dry-run` (and optionally `lantern fix <port>` + `lantern fix --rollback <backup>`).
5. Report any false positives, confusing wording, or platform issues using the **Beta Feedback** GitHub Issue template.
