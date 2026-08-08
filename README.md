<div align="center">

# Firewall

**Policy-driven, auditable host security for Linux and Windows**

CLI-first audit and control-plane foundation, written in Go.

[![CI](https://github.com/erkanrzgc/firewall/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/erkanrzgc/firewall/actions/workflows/ci.yml)
[![CodeQL](https://github.com/erkanrzgc/firewall/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/erkanrzgc/firewall/actions/workflows/codeql.yml)
[![Security](https://github.com/erkanrzgc/firewall/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/erkanrzgc/firewall/actions/workflows/security.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/erkanrzgc/firewall/badge)](https://scorecard.dev/viewer/?uri=github.com/erkanrzgc/firewall)
[![MIT License](https://img.shields.io/github/license/erkanrzgc/firewall)](LICENSE)
[![Ko-fi](https://img.shields.io/badge/Ko--fi-Support-ff5e5b?logo=ko-fi&logoColor=white)](https://ko-fi.com/erkanrzgc)

[Overview](#overview) ·
[Capabilities](#capabilities) ·
[Quick start](#quick-start) ·
[Network visibility](#network-visibility) ·
[Security](#security-model) ·
[Roadmap](#roadmap)

</div>

> [!IMPORTANT]
> `v0.1.0-dev` is a pre-release engineering foundation. It validates, plans,
> audits, and observes, but does **not** yet enforce policy with nftables or
> Windows Filtering Platform. Do not treat the current build as a complete
> firewall.

## Overview

Firewall is being rebuilt as a native, policy-driven host security system with
clear privilege boundaries and no packet-by-packet userspace dependency.
The current foundation provides:

- **Typed policy** — strict YAML/JSON parsing, stable rule IDs, capability
  validation, deterministic hashes, diffs, and shadow analysis.
- **Auditable state** — SQLite WAL revisions, compare-and-swap updates,
  idempotency keys, confirmation deadlines, and rollback state.
- **Network visibility** — TCP/UDP socket inventory, bounded TCP connect
  scanning, and metadata-only Linux packet observation.
- **Local management** — a CLI-first workflow and an optional loopback-only web
  console with a single-use bootstrap token.
- **Honest capability reporting** — unsupported platform semantics fail
  validation instead of being silently weakened.

The audit backend rejects `additive` and `authoritative` enforcement modes until
their native backends exist. Packet metadata is not yet correlated with policy
rules or automatically converted into allow suggestions.

## Capabilities

| Capability | Linux | Windows | Notes |
|---|:---:|:---:|---|
| YAML/JSON policy validation | Available | Available | Strict schema and capability checks |
| Deterministic plan and shadow analysis | Available | Available | Stable canonical hash and diff |
| Revision and audit store | Available | Available | SQLite WAL with bounded retention |
| Confirm timeout and rollback state | Available | Available | Revision state; no kernel enforcement yet |
| TCP/UDP socket inventory | Available | — | Linux `/proc` implementation |
| Packet metadata observation | Available | — | Requires root or `CAP_NET_RAW`; no payload capture |
| Bounded TCP connect scan | Available | Available | One target and at most 1,024 ports |
| Local web console | Available | Available | Audit mode; loopback-only and opt-in |
| nftables enforcement | Planned | N/A | Native Linux backend |
| WFP enforcement | N/A | Planned | Native Windows backend |
| eBPF and Kubernetes integration | Planned | Planned | Post-foundation work |

## Quick start

### Build

A supported Go 1.25+ toolchain is required; Go 1.26.5 is recommended.

```sh
go test ./...

go build -o bin/firewall-cli ./cmd/firewall-cli
go build -o bin/firewall-agent ./cmd/firewall-agent
go build -o bin/firewall-enforcer ./cmd/firewall-enforcer
go build -o bin/firewall-web ./cmd/firewall-web
```

### Create and inspect a policy

Start with a safe audit policy:

```sh
bin/firewall-cli policy init \
  --profile workstation \
  --name my-host > policy.yaml

bin/firewall-cli policy validate policy.yaml
bin/firewall-cli policy plan policy.yaml
```

Apply creates a pending revision. Confirm it with the returned token before the
deadline:

```sh
bin/firewall-cli policy apply \
  --expected-revision 0 \
  --idempotency-key first-audit \
  --confirm-timeout 120s \
  policy.yaml

bin/firewall-cli policy confirm CONFIRMATION_TOKEN
```

Run `firewall-agent` against the same state database to reconcile expired pending
applies continuously. Without the agent, the next `status` command performs the
same reconciliation.

### CLI map

| Command | Purpose |
|---|---|
| `doctor` | Check the local runtime and dependencies |
| `status` | Show policy and revision state |
| `capabilities` | Report available platform features |
| `policy init\|validate\|plan\|simulate` | Create, inspect, and dry-run policies |
| `policy apply\|confirm\|rollback\|export\|drift` | Manage revisions and detect kernel drift |
| `events tail` | Read bounded audit events |
| `stats` | Show per-rule kernel counters (nftables) |
| `guard status\|unban` | Inspect and manage dynamic bans |
| `backup\|restore` | Snapshot and restore the state database |
| `inspect ports` | Inventory local TCP/UDP sockets |
| `inspect packets` | Observe Linux packet metadata |
| `scan` | Run a bounded TCP connect scan |
| `ui` | Launch the optional local console |

Read commands support `--output table|json|yaml`. Use `--state PATH` to select
the SQLite database; otherwise the platform's local state directory is used.
Use `--enforcer audit|nftables` (or `FIREWALL_ENFORCER`) to choose the
enforcement backend; kernel enforcement requires root or `CAP_NET_ADMIN`.

## Network visibility

### Local ports

```sh
bin/firewall-cli inspect ports --listening --processes
```

### Packet metadata

Linux packet observation records headers and metadata only. Packet payloads are
not retained or printed.

```sh
sudo bin/firewall-cli inspect packets \
  --interface eth0 \
  --count 100 \
  --duration 30s
```

### Bounded port scan

```sh
bin/firewall-cli scan \
  --target 192.0.2.10 \
  --ports 22,80,443,8000-8010
```

Scanning is deliberately constrained to one hostname or IP, 1,024 ports,
128 concurrent connections, and a five-second maximum per-port timeout. UDP
socket inventory is available, but active UDP scanning is not.

## Local web console

The web console is disabled until explicitly launched:

```sh
bin/firewall-cli ui --binary bin/firewall-web
```

It binds to a random `127.0.0.1` port and emits a one-time bootstrap URL.
The server uses an HttpOnly/SameSite cookie, CSRF protection, a strict content
security policy, bounded bodies and requests, and no CDN assets or remote
listener.

## Policy model and API

| Resource | Description |
|---|---|
| [`examples/workstation-audit.yaml`](examples/workstation-audit.yaml) | Safe workstation audit example |
| [`schema/policy-v1.schema.json`](schema/policy-v1.schema.json) | Policy v1 JSON Schema |
| [`api/v1/firewall.proto`](api/v1/firewall.proto) | Intended local gRPC v1 contract |
| [`docs/threat-model.md`](docs/threat-model.md) | Trust boundaries and security assumptions |
| [`docs/roadmap.md`](docs/roadmap.md) | Delivery stages and platform direction |

Rules cover direction, action, IPv4/IPv6, TCP/UDP/ICMP, CIDRs, port ranges,
interfaces, conntrack states, logging, rate limits, and declared Linux/Windows
workload identities.

The Protobuf contract documents the intended local API. Generated stubs,
Unix-socket/named-pipe authorization, and the gRPC server are not shipped yet.
There is no remote TCP API.

<details>
<summary><strong>Stable CLI exit codes</strong></summary>

| Code | Meaning |
|---:|---|
| 0 | Success |
| 2 | Invalid input or command usage |
| 3 | Policy validation failure |
| 4 | Revision conflict |
| 5 | Capability or state unavailable |
| 6 | Permission denied |
| 10 | Internal or runtime error |

</details>

## Security model

The control plane treats policy files, local API requests, telemetry producers,
and kernel state as untrusted inputs. Its design centers on:

- strict schemas and explicit capability failures;
- compare-and-swap revisions and idempotent operations;
- a 120-second default confirmation deadline;
- payload-free, bounded observation and audit channels;
- an unprivileged control/web plane and a narrow typed enforcer boundary;
- ownership of project-specific kernel objects only.

Root compromise, malicious kernel modules, firmware attacks, remote fleet
management, TLS interception, gateway/NAT use, and custom Windows kernel
callouts are outside the current scope.

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Roadmap

The planned Linux backend will own a dedicated `inet` nftables table, apply
atomic batches, retain last-known-good state in the kernel, and leave
firewalld/UFW and foreign nftables objects untouched.

The planned Windows backend will use a dedicated WFP provider and sublayer with
persistent ALE filters. It will not disable Windows Defender Firewall.

Optional eBPF work will focus on XDP early drop, tc telemetry, and cgroup
workload identity; it will not replace the stateful firewall. Kubernetes adapter
and chainable policy meta-plugin work follows the native host backends.

See the [project roadmap](docs/roadmap.md) for the staged plan.

### Domain filtering limitation

Resolving a domain to IP addresses is not equivalent to reliably blocking a
website. DoH, DoQ, shared hosting/CDNs, changing DNS answers, and ECH make that
claim unsafe. A future TTL-bound A/AAAA set module may be offered with explicit
limitations; TLS interception is out of scope.

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a change. This project
follows the [Contributor Covenant](CODE_OF_CONDUCT.md).

If the project is useful to you, development can be supported through
[Ko-fi](https://ko-fi.com/erkanrzgc).

## License

[MIT](LICENSE) © erkanrzgc
