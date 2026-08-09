# Roadmap

## Foundation — implemented in `v0.1.0-dev`

- Typed policy IR, strict YAML/JSON parsing, JSON Schema.
- Deterministic canonicalization/hash, plan/diff, shadow warnings.
- SQLite WAL revisions, bounded events, last-known-good state.
- Expected revision, idempotency, confirmation timeout and rollback.
- Audit-only CLI and optional secured local console.
- Linux TCP/UDP socket inventory and metadata-only packet observation.
- Bounded single-target TCP connect scan.
- Draft protobuf v1 contract.
- Full-screen terminal dashboard with four themes and direct service/store
  operations.
- Persistent, resizable Unix PTY terminal with VT emulation, scrollback,
  interactive applications, child mouse forwarding, and root-shell consent.

## Terminal portability and hardening — next

- Manual compatibility matrix for Bash, Zsh, `vim`, `less`, `top`/`htop`,
  common terminal emulators, SSH, and tmux.
- Native embedded terminal implementation for non-Unix platforms; the current
  dashboard displays an explicit unsupported message there.
- Accessibility review for palettes, focus indicators, and keyboard-only use.

## Native host enforcement — next

- Linux dedicated `inet` nftables table using atomic netlink batches.
- Ownership markers, authoritative-manager conflict checks, additive caveats.
- conntrack state, IPv4/IPv6, TCP/UDP/ICMP, sets/maps, drift reconciliation.
- Narrow root enforcer with Unix peer credentials and viewer/operator/admin roles.
- Windows WFP provider/sublayer transactions, persistent ALE filters, application
  and user identity, service SID and named-pipe ACL.
- Correlate bounded traffic metadata with policy matches and produce reviewed
  frequency/source/risk suggestions; never auto-create allow rules.
- Disposable namespace/VM integration and chaos tests.

## Optional identity and telemetry

- cgroup v2/systemd/container/pod identity resolution.
- XDP known-bad CIDR and early rate mitigation after attachment probes.
- tc telemetry with bounded maps/ring buffers and visible loss counters.
- No replacement of existing XDP/tc owner unless safe composition is proven.

## Kubernetes

- Non-enforcing Cilium/Calico adapter for NetworkPolicy audit/import and identity.
- Chainable CNI policy meta-plugin without routing or IPAM.
- kind tests for pod churn, label changes, and stale identity cleanup.

## Release engineering

- Linux packages and systemd units; Windows ZIP/MSI preview; Helm artifacts.
- Checksums, SPDX SBOM, artifact attestations and Sigstore signatures.
- Authenticode is required before Windows GA or a v1.0 claim.
- Measured throughput/p95 baseline and a 10% regression release gate.

## Post-v1

- Linux gateway/NAT/forwarding profile.
- TTL-bound A/AAAA domain sets with explicit DoH/DoQ/ECH limitations.
- macOS and remote multi-node console only after a separate design review.
