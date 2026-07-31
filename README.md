# Firewall

[![CI](https://github.com/erkanrzgc/firewall/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/erkanrzgc/firewall/actions/workflows/ci.yml)
[![CodeQL](https://github.com/erkanrzgc/firewall/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/erkanrzgc/firewall/actions/workflows/codeql.yml)
[![Security](https://github.com/erkanrzgc/firewall/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/erkanrzgc/firewall/actions/workflows/security.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/erkanrzgc/firewall/badge)](https://scorecard.dev/viewer/?uri=github.com/erkanrzgc/firewall)
[![MIT License](https://img.shields.io/github/license/erkanrzgc/firewall)](LICENSE)
[![Ko-fi](https://img.shields.io/badge/Ko--fi-Support-ff5e5b?logo=ko-fi&logoColor=white)](https://ko-fi.com/erkanrzgc)

> Pre-release engineering foundation for a policy-driven, auditable host firewall.

The repository is being rebuilt in Go. The current `v0.1.0-dev` tree ships a
CLI-first **audit/control plane**: strict typed policies, deterministic planning,
revision history, confirmation timeouts, bounded audit events, a loopback-only
local console, TCP/UDP socket inventory, bounded TCP connect scanning, and
metadata-only packet observation on Linux.

It does **not** yet enforce policy with nftables or Windows Filtering Platform.
The audit backend rejects `additive` and `authoritative` policy modes instead of
silently pretending to enforce them.

At this stage, “audit” means policy/revision operation auditing. Explicit packet
inspection is available, but captured metadata is not yet correlated with policy
rules or converted into allow suggestions.

## Status

| Capability | Linux | Windows | Current state |
|---|---:|---:|---|
| Strict YAML/JSON policy validation | Yes | Yes | Implemented |
| Deterministic hash, plan and shadow analysis | Yes | Yes | Implemented |
| SQLite WAL revision/audit store | Yes | Yes | Implemented |
| Confirm timeout and rollback state machine | Yes | Yes | Implemented for revision state |
| TCP/UDP local socket inventory | Yes | No | Linux `/proc` implementation |
| Metadata-only packet observation | Yes | No | Requires root or `CAP_NET_RAW` |
| Bounded TCP connect scan | Yes | Yes | One target, at most 1,024 ports |
| Local web console | Yes | Yes | Audit mode; loopback and single-use token |
| nftables enforcement | No | N/A | Planned; not shipped |
| WFP enforcement | N/A | No | Planned; not shipped |
| eBPF/XDP/tc and Kubernetes integration | No | No | Planned; not shipped |

No pre-release binary should be treated as a complete firewall. The project will
not publish a public `v0.1` release until its final product name and native
enforcement safety gates are settled.

## Threat model

The control plane treats policy files, local API requests, telemetry producers,
and kernel state as untrusted inputs. It is designed around:

- strict schemas and capability failures instead of semantic downgrades;
- compare-and-swap revisions and idempotency keys;
- an explicit confirmation deadline (120 seconds by default);
- payload-free, bounded observation and audit channels;
- an unprivileged control/web plane and a future narrow typed enforcer;
- ownership of only project-specific kernel objects.

The current audit backend provides no packet blocking. Root compromise, malicious
kernel modules, firmware attacks, remote fleet management, TLS interception,
domain-accurate filtering, gateway/NAT use, and custom Windows kernel callouts
are outside the present scope. See [the complete threat model](docs/threat-model.md).

## Build

The module requires a supported Go 1.25+ toolchain and recommends Go 1.26.5.
Older compilers are rejected because their standard libraries contain known
reachable vulnerabilities:

```sh
go test ./...
go build -o bin/firewall-cli ./cmd/firewall-cli
go build -o bin/firewall-agent ./cmd/firewall-agent
go build -o bin/firewall-enforcer ./cmd/firewall-enforcer
go build -o bin/firewall-web ./cmd/firewall-web
```

## CLI quickstart

Create a safe audit policy and inspect its plan:

```sh
bin/firewall-cli policy init --profile workstation --name my-host > policy.yaml
bin/firewall-cli policy validate policy.yaml
bin/firewall-cli policy plan policy.yaml
```

Apply creates a pending revision. Save the returned token and confirm before the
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
applies continuously. Without the agent, `status` also reconciles an expired
revision on its next invocation.

Useful commands:

```text
doctor
status
capabilities
policy init|validate|plan|apply|confirm|rollback|export
events tail
inspect ports
inspect packets
scan
ui
```

All read commands support `--output table|json|yaml`. `--state PATH` selects the
SQLite database. The default is under the user's XDG/local state directory.

### Network inspection

Local TCP and UDP sockets:

```sh
bin/firewall-cli inspect ports --listening --processes
```

Linux packet metadata (no payload is retained or printed):

```sh
sudo bin/firewall-cli inspect packets --interface eth0 --count 100 --duration 30s
```

A deliberately bounded, unprivileged TCP connect scan:

```sh
bin/firewall-cli scan --target 192.0.2.10 --ports 22,80,443,8000-8010
```

The scan accepts one hostname/IP, at most 1,024 ports, at most 128 concurrent
connections, and a maximum five-second per-port timeout. UDP inventory is
supported; active UDP scanning is not, because a connect-style probe cannot
reliably classify UDP ports.

## Local web console

Place both binaries on `PATH`, then run:

```sh
bin/firewall-cli ui --binary bin/firewall-web
```

The web process binds only a random `127.0.0.1` port and prints a one-time
bootstrap URL. It uses an HttpOnly/SameSite cookie, CSRF token, strict CSP,
bounded bodies, bounded requests, no CDN assets, and no remote listener. It is
off unless explicitly launched.

## Policy and API

- Example: [`examples/workstation-audit.yaml`](examples/workstation-audit.yaml)
- JSON Schema: [`schema/policy-v1.schema.json`](schema/policy-v1.schema.json)
- Protobuf contract: [`api/v1/firewall.proto`](api/v1/firewall.proto)

Rules have stable IDs and explicit precedence. Selectors cover direction, action,
IPv4/IPv6, TCP/UDP/ICMP, CIDRs, port ranges, interfaces, conntrack states,
logging/rate limits, and declared Linux/Windows workload identities. Unsupported
identity or capability semantics are validation errors.

The protobuf file defines the intended local gRPC v1 surface. Generated stubs,
Unix-socket/named-pipe authorization, and the gRPC server are not shipped yet.
There is no remote TCP API.

## Exit codes

| Code | Meaning |
|---:|---|
| 0 | Success |
| 2 | Invalid input or command usage |
| 3 | Policy validation failure |
| 4 | Revision conflict |
| 5 | Capability/state unavailable |
| 6 | Permission denied |
| 10 | Internal/runtime error |

## Platform direction

The planned native Linux backend will own a dedicated `inet` nftables table,
use atomic batches, keep last-known-good state in the kernel, and leave
firewalld/UFW/foreign nftables objects alone. The planned Windows backend will
use a dedicated WFP provider/sublayer and persistent ALE filters without
disabling Windows Defender Firewall.

eBPF will be optional for XDP early drop, tc telemetry, and cgroup workload
identity; it will not replace the stateful firewall. Kubernetes adapter and
chainable policy meta-plugin work remains post-foundation. See
[`docs/roadmap.md`](docs/roadmap.md).

## Domain filtering limitation

The project does not claim that resolving a domain to IP addresses blocks a
website. DoH, DoQ, shared hosting/CDNs, changing DNS answers, and ECH make that
claim unsafe. A future TTL-bound A/AAAA set module may be offered with explicit
limitations; TLS interception is out of scope.

## Security and contributing

Please read [SECURITY.md](SECURITY.md) before reporting a vulnerability and
[CONTRIBUTING.md](CONTRIBUTING.md) before submitting a change. The project
follows the [Contributor Covenant](CODE_OF_CONDUCT.md).

## License

[MIT](LICENSE) © erkanrzgc
