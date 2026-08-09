<div align="center">

# Firewall

**Policy-driven, auditable host security for Linux**

A CLI-first host firewall control plane with real nftables enforcement,
built in Go. Define firewall policy as typed YAML, validate and plan it,
apply it atomically to the kernel, and let an agent detect drift — all with
a full audit trail.

<p>
  <a href="https://github.com/erkanrzgc/firewall/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/erkanrzgc/firewall/ci.yml?branch=main&style=for-the-badge&logo=githubactions&logoColor=white&label=CI"></a>
  <a href="https://github.com/erkanrzgc/firewall/actions/workflows/security.yml"><img alt="Security" src="https://img.shields.io/github/actions/workflow/status/erkanrzgc/firewall/security.yml?branch=main&style=for-the-badge&logo=githubactions&logoColor=white&label=Security"></a>
  <a href="https://github.com/erkanrzgc/firewall/actions/workflows/codeql.yml"><img alt="CodeQL" src="https://img.shields.io/github/actions/workflow/status/erkanrzgc/firewall/codeql.yml?branch=main&style=for-the-badge&logo=github&logoColor=white&label=CodeQL"></a>
  <a href="https://github.com/erkanrzgc/firewall/actions/workflows/supply-chain.yml"><img alt="Supply chain" src="https://img.shields.io/github/actions/workflow/status/erkanrzgc/firewall/supply-chain.yml?branch=main&style=for-the-badge&logo=dependabot&logoColor=white&label=Supply%20Chain"></a>
</p>

<p>
  <a href="go.mod"><img alt="Go version" src="https://img.shields.io/github/go-mod/go-version/erkanrzgc/firewall?style=flat-square&logo=go&logoColor=white&color=00ADD8"></a>
  <a href="#installation"><img alt="Linux" src="https://img.shields.io/badge/platform-Linux-FCC624?style=flat-square&logo=linux&logoColor=black"></a>
  <a href="#architecture"><img alt="nftables" src="https://img.shields.io/badge/engine-nftables-7C3AED?style=flat-square&logo=linux&logoColor=white"></a>
  <a href="#architecture"><img alt="SQLite" src="https://img.shields.io/badge/state-SQLite-003B57?style=flat-square&logo=sqlite&logoColor=white"></a>
  <a href="#features"><img alt="Real PTY terminal" src="https://img.shields.io/badge/terminal-real%20PTY-16A34A?style=flat-square&logo=gnometerminal&logoColor=white"></a>
</p>

<p>
  <a href="https://goreportcard.com/report/github.com/erkanrzgc/firewall"><img alt="Go Report Card" src="https://goreportcard.com/badge/github.com/erkanrzgc/firewall"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/erkanrzgc/firewall"><img alt="OpenSSF Scorecard" src="https://api.scorecard.dev/projects/github.com/erkanrzgc/firewall/badge"></a>
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/github/license/erkanrzgc/firewall?color=22C55E"></a>
  <a href="https://github.com/erkanrzgc/firewall/commits/main"><img alt="Last commit" src="https://img.shields.io/github/last-commit/erkanrzgc/firewall?color=F59E0B"></a>
  <a href="https://github.com/erkanrzgc/firewall/stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/erkanrzgc/firewall?style=social"></a>
  <a href="https://github.com/erkanrzgc/firewall/issues"><img alt="Open issues" src="https://img.shields.io/github/issues/erkanrzgc/firewall?color=EF4444"></a>
</p>

[Features](#features) ·
[Installation](#installation) ·
[Quick start](#quick-start) ·
[CLI reference](#cli-reference) ·
[Policy model](#policy-model) ·
[Security model](#security-model) ·
[Roadmap](#roadmap)

</div>

---

> [!NOTE]
> **Status:** `v0.1.0-dev` — the control plane, nftables enforcement,
> dynamic guard, drift detection, and local tooling are implemented and
> tested. Windows Filtering Platform enforcement and privilege separation
> remain on the roadmap. Linux enforcement requires root or `CAP_NET_ADMIN`.

## Features

| Area | What you get |
|---|---|
| **Typed policy** | Strict YAML/JSON parsing, JSON Schema, stable rule IDs, capability validation, deterministic hashing |
| **Plan & analyze** | Diff between revisions, shadow-rule detection, `policy simulate` dry-run via `nft -c` |
| **nftables enforcement** | Atomic batch apply of `allow` / `deny` / `audit`, conntrack states, rate limits, per-rule logging and counters |
| **Auditable state** | SQLite WAL revisions, compare-and-swap, idempotency keys, confirmation deadlines, automatic rollback |
| **Drift detection** | Fingerprints the enforced kernel state and reports when rules change out-of-band |
| **Dynamic guard** | fail2ban-style source blocking — tails journald and log files, scores offenders, bans via kernel-timeout sets |
| **Network visibility** | Socket inventory, bounded TCP connect scan, metadata-only packet observation (no payloads) |
| **Operational tooling** | `stats`, `backup` / `restore`, systemd units, single-command install |
| **Terminal dashboard** | Mouse + keyboard TUI with live status, stats, events, bans, 4 themes, and a persistent real PTY shell |
| **Structured logging** | Rotating JSON logs to `/var/log/firewall/` + journald |
| **Local console** | Optional loopback-only web UI with bootstrap token, CSRF, and strict CSP |

## Architecture

Five small binaries around a shared core:

```
firewall-cli        User-facing command-line tool
firewall-agent      Daemon: reconcile expired applies + drift detection
firewall-guard      Daemon: dynamic source blocking (fail2ban-style)
firewall-enforcer   Capability probe for an enforcement backend
firewall-web        Optional loopback-only local web console
```

```
┌─────────────┐     ┌──────────────┐     ┌──────────────────┐
│  firewall-cli │ ──▶ │  policy core  │ ──▶ │  SQLite store     │
│  firewall-web │     │  (validate,   │     │  (revisions,      │
│  firewall-agent│    │   plan, hash) │     │   events, LKG)    │
└─────────────┘     └──────┬───────┘     └──────────────────┘
                           │
                    ┌──────▼───────┐
                    │   enforcer   │
                    │  audit/ nft   │
                    │   tables      │
                    └──────┬───────┘
                           ▼
                 ┌──────────────────┐
                 │   kernel rules   │
                 │  (inet firewalld)│
                 └──────────────────┘
```

The enforcer owns a dedicated `inet firewalld` table and never touches foreign
rulesets. Enforcement happens in a single atomic `nft -f -` batch: if any rule
fails, the kernel applies none of them.

## Installation

### From source

Requires Go 1.26.5+ and (for enforcement) `nftables` ≥ 0.9.

```sh
make build                      # builds all binaries into ./bin
make test                       # unit tests
make check                      # vet + staticcheck + race tests
```

### One-command install

```sh
sudo ./scripts/install.sh
```

This installs the binaries to `/usr/local/bin`, copies systemd units and
example assets, creates the state and config directories, and prints the
commands to enable the agent and guard daemons.

### Run as a daemon (systemd)

```sh
sudo systemctl enable --now firewall-agent   # drift detection + reconciliation
sudo systemctl enable --now firewall-guard   # dynamic source blocking
```

Unit files live in [`deploy/systemd/`](deploy/systemd/) and write state to
`/var/lib/firewall/state.db`.

## Quick start

### 1. Check the runtime

```sh
firewall-cli doctor
firewall-cli --enforcer=nftables capabilities
```

### 2. Create and inspect a policy

```sh
firewall-cli policy init --profile server --name my-host > policy.yaml
firewall-cli policy validate policy.yaml
firewall-cli policy plan policy.yaml          # diff against the active revision
```

### 3. Dry-run before applying

```sh
sudo firewall-cli --enforcer=nftables policy simulate policy.yaml
```

`simulate` renders the policy to nftables and validates it with `nft -c`
(check mode) without touching kernel state.

### 4. Apply and confirm

```sh
sudo firewall-cli --enforcer=nftables policy apply \
  --expected-revision 0 \
  --idempotency-key first-apply \
  --confirm-timeout 120s \
  policy.yaml

firewall-cli policy confirm CONFIRMATION_TOKEN
```

Apply creates a **pending** revision. You must confirm it with the returned
token before the deadline; otherwise the agent (or the next `status`) rolls
it back automatically. Every operation is recorded as an auditable event.

### 5. Watch it

```sh
firewall-cli stats                      # per-rule kernel packet/byte counters
firewall-cli policy drift               # enforce state vs active revision
firewall-cli events tail --limit 50     # audit trail
```

### 6. Enable dynamic blocking (fail2ban-style)

```sh
sudo cp examples/guard.yaml /etc/firewall/guard.yaml   # edit thresholds
sudo firewall-guard --config=/etc/firewall/guard.yaml
```

Or as a daemon: `sudo systemctl enable --now firewall-guard`.

## CLI reference

Read commands support `--output table|json|yaml`. Global flags: `--state PATH`
selects the SQLite database, `--enforcer audit|nftables` selects the backend
(`audit` by default).

| Command | Purpose |
|---|---|
| *(no command)* | Open the dashboard when stdin is a TTY; otherwise print usage and exit 2 |
| `dashboard` | Open the full terminal dashboard |
| `menu` | Open the smaller keyboard-driven menu |
| `doctor` | Check runtime prerequisites |
| `status` | Show revision and confirmation state |
| `capabilities` | Report probed platform capabilities |
| `policy init\|validate\|plan` | Create and inspect typed policies |
| `policy simulate` | Validate nftables syntax without applying |
| `policy apply\|confirm\|rollback` | Change revision state safely |
| `policy drift` | Compare enforced kernel state to active revision |
| `policy export` | Export the active or selected revision |
| `events tail` | Read bounded audit events |
| `stats` | Show per-rule kernel counters (nftables) |
| `guard start\|stop\|status\|unban` | Start/stop the guard and manage dynamic bans |
| `backup\|restore` | Snapshot and restore the state database |
| `inspect ports` | List local TCP/UDP sockets |
| `inspect packets` | Capture packet metadata only (Linux) |
| `scan` | Bounded TCP connect scan of one target |
| `ui` | Launch the optional local web console |
| `version` | Print version |

### Exit codes

| Code | Meaning |
|---:|---|
| 0 | Success |
| 2 | Invalid input or command usage |
| 3 | Policy validation failure |
| 4 | Revision conflict |
| 5 | Capability or state unavailable |
| 6 | Permission denied |
| 10 | Internal or runtime error |
| 130 | Interrupted (Ctrl+C) — exits cleanly without an error trace |

## Policy model

A policy is a single YAML/JSON document pinned to
`apiVersion: firewall.erkanrzgc.dev/v1` and `kind: HostFirewallPolicy`:

```yaml
apiVersion: firewall.erkanrzgc.dev/v1
kind: HostFirewallPolicy
metadata:
  name: my-host
spec:
  mode: authoritative          # audit | additive | authoritative
  profile: server              # server | workstation | zero-trust
  defaultInbound: deny
  defaultOutbound: allow
  rules:
    - id: allow-https
      precedence: 100
      direction: inbound
      action: allow
      family: ipv4
      protocol: tcp
      remoteCIDRs: [10.0.0.0/8]
      ports: [{from: 443}]
    - id: rate-limit-ssh
      precedence: 110
      direction: inbound
      action: deny
      family: any
      protocol: tcp
      ports: [{from: 22}]
      rateLimit: {rate: 5, burst: 10, unit: minute}
      log: {enabled: true, prefix: ssh-limit}
```

Rules cover direction, action, IPv4/IPv6, TCP/UDP/ICMP, CIDRs, port ranges,
interfaces, conntrack states, logging, rate limits, and declared Linux/Windows
workload identities. See [`examples/`](examples/) and the
[`schema/policy-v1.schema.json`](schema/policy-v1.schema.json).

**Enforcement modes**

| Mode | Behavior |
|---|---|
| `audit` | Validate, plan, and record — never write kernel rules |
| `additive` | Apply the policy rules; leave the default verdict `accept` |
| `authoritative` | Apply rules and set default verdicts from the policy (deny-closed) |

The `audit` backend rejects `additive` and `authoritative` until a native
backend is selected with `--enforcer=nftables`.

## Network visibility

```sh
# Listening TCP/UDP sockets with owning processes
firewall-cli inspect ports --listening --processes

# Packet metadata only (headers, never payloads)
sudo firewall-cli inspect packets --interface eth0 --count 100 --duration 30s

# Bounded TCP connect scan (1 target, ≤1,024 ports, ≤128 concurrency)
firewall-cli scan --target 192.0.2.10 --ports 22,80,443,8000-8010
```

## Terminal dashboard

Run `firewall-cli` on a TTY, or use `firewall-cli dashboard` explicitly, to
open the full-screen mouse and keyboard UI. `firewall-cli menu` retains the
smaller menu. An argsless invocation through a pipe does not try to enter raw
mode: it prints usage and exits with code 2.

```
 FIREWALL CONTROL CENTRE  nftables                         dark  15:14:01
 Apply  Guard Start  Guard Stop  Status  Events  Stats  Backup  Restore
╭──────────────────────────────────────────────────────────────────────────╮
│ POLICY STATUS   revision 3 · last known good 3 · confirmation none       │
╰──────────────────────────────────────────────────────────────────────────╯
┌ TERMINAL · FOCUSED (Ctrl+] dashboard)────────────────────────── [□] [×] ┐
│$ vim /etc/firewall/policy.yaml                                           │
│                                                                          │
└──────────────────────────────────────────────────────────────────────────┘
```

| Key / input | Action |
|---|---|
| `←` / `→` / `Tab`, then `Enter` | Select and run a dashboard action |
| `T` | Show and focus the embedded terminal |
| `F` | Cycle theme (dark → light → neon → matrix) |
| `Q` / `Ctrl+C` | Quit while the dashboard has focus |
| `Ctrl+]` | Return from terminal focus to dashboard focus |
| Terminal mouse wheel | Scroll terminal history unless the child requested mouse reporting |
| Drag terminal title bar | Resize the docked terminal to a minimum of 6 rows |
| `□` / `×` | Maximize/restore or hide the terminal panel |
| `R` | Restart a shell that exited |

The terminal is a persistent Unix PTY running `$SHELL` (or `/bin/sh`) in the
dashboard's working directory with `TERM=xterm-256color`. Shell built-ins,
pipes, redirection, Unicode, ANSI colors, alternate-screen programs such as
`vim`, and interactive tools such as `less` and `top` work normally. Hiding
the panel preserves the shell and its current command. Outer-terminal resize
events update both the VT grid and PTY winsize.

When the child enables xterm mouse modes 1000/1002/1003 and 1006, mouse events
inside the terminal are forwarded to it. Terminal chrome is never forwarded.
When the dashboard runs with effective UID 0, every new PTY requires a visible
`ROOT SHELL` confirmation; there is no automatic elevation. Closing the
dashboard hangs up the shell process group and forcibly cleans it up after a
short grace period. On platforms without Unix PTYs, the dashboard remains
available and the terminal panel reports that it is unsupported.

## Logging

Operational and audit events are written as structured JSON to
`/var/log/firewall/` (override with `FIREWALL_LOG_DIR` or `--log-dir`):

```
/var/log/firewall/
├── agent.log    # agent: reconcile + drift detection
├── guard.log    # guard: bans and alerts
└── apply.log    # policy apply / confirm / rollback
```

Files rotate at 10 MiB and keep up to 5 backups. Under systemd the same events
also flow to journald (`journalctl -u firewall-agent -f`), because daemons log
to both the file and stderr.

## Security model

The control plane treats policy files, local API requests, and kernel state as
untrusted inputs. Design principles:

- **Strict validation** — unknown fields and unsupported semantics fail loudly.
- **Atomic enforcement** — one `nft -f` batch; failure applies nothing.
- **Ownership discipline** — only the `inet firewalld` table is managed.
- **Fail-safe revisions** — confirmation deadlines, automatic rollback,
  last-known-good tracking, compare-and-swap.
- **Bounded observation** — metadata-only packet capture, size-capped events,
  limited scan scope.
- **Hardened local console** — loopback-only, bootstrap token, HttpOnly/SameSite
  cookies, CSRF, strict CSP, no CDN or remote listeners.

Out of scope today: malicious kernel modules, remote fleet management, TLS
interception, gateway/NAT forwarding, and custom Windows callouts.

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Documentation

| Resource | Description |
|---|---|
| [`docs/threat-model.md`](docs/threat-model.md) | Trust boundaries and security assumptions |
| [`docs/roadmap.md`](docs/roadmap.md) | Delivery stages and platform direction |
| [`docs/design-influences.md`](docs/design-influences.md) | Design philosophy references |
| [`api/v1/firewall.proto`](api/v1/firewall.proto) | Intended local gRPC v1 contract |
| [`CHANGELOG.md`](CHANGELOG.md) | Release history |

## Roadmap

- Native enforcement is **implemented for Linux** via nftables.
- Next: Windows Filtering Platform backend, privilege separation
  (unprivileged agent ↔ privileged enforcer over a peer-credentialed socket),
  Prometheus metrics, and iptables-legacy fallback.
- Longer term: eBPF/XDP early mitigation, Kubernetes adapters, and release
  engineering (packages, SBOM, signatures).

See the [project roadmap](docs/roadmap.md) for details.

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a change. This project
follows the [Contributor Covenant](CODE_OF_CONDUCT.md).

## License

[MIT](LICENSE) © erkanrzgc
