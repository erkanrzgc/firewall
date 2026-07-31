# Threat model

## Security objectives

1. A malformed or unsupported policy must fail closed at validation time.
2. A control-plane crash must never turn kernel enforcement into per-packet
   userspace forwarding and must not clear the last-known-good kernel policy.
3. An accidental default-deny apply must roll back unless explicitly confirmed.
4. Unprivileged viewers must not mutate policy; operators and administrators must
   receive only their documented typed operations.
5. Telemetry pressure must not exhaust memory or block enforcement.
6. The project must never alter firewall objects it does not own.

## Trust boundaries

```text
policy/CLI/web (untrusted input)
            |
            v
unprivileged agent: validate, plan, revision, audit
            |
      typed broker protocol
            |
            v
privileged enforcer: owned nftables/WFP namespace only
            |
            v
kernel packet path (last-known-good survives process exit)
```

The current development tree implements the input, policy, revision, audit, and
local-web portions. It uses an audit enforcer; the privileged boundary and kernel
backends are not yet shipped.

## Adversaries and failures

- A local unprivileged user attempting unauthorized policy mutation.
- A malicious or compromised local web origin attempting CSRF or token theft.
- A malformed YAML/JSON/protobuf request intended to consume resources or trigger
  a semantic downgrade.
- Concurrent operators racing to apply revisions.
- A failed health check, agent/enforcer crash, disk-full state, or lost
  confirmation.
- A slow telemetry client or event flood.
- A second firewall manager modifying system policy.
- A workload attempting to impersonate another cgroup, application, publisher,
  user, container, or pod identity.

## Current mitigations

- Unknown policy fields are rejected and bodies are limited to 4 MiB.
- Policies use deterministic canonical JSON and SHA-256 hashes.
- Rule IDs and precedence are unique; conservative shadow warnings identify
  unreachable rules.
- Apply uses expected revision, idempotency key, confirmation token, and a
  bounded timeout.
- SQLite uses WAL, immediate transactions, one writer connection, seven-day
  event retention, and a 256 MiB event-data budget.
- The web console uses loopback-only random binding, a single-use bootstrap
  token, HttpOnly/SameSite cookie, CSRF, CSP, no CDN, and request/body limits.
- Packet observation keeps only timestamp, interface, length, IPs, protocol,
  ports, and TCP flags. Payload bytes are discarded.

## Required native-enforcement gates

Native enforcement cannot be called production-ready until network namespace and
Windows VM tests demonstrate atomic apply/failure, restart persistence,
confirmation rollback, IPv4/IPv6 stateful flows, required ICMPv6/NDP/PMTU,
foreign-manager coexistence, unauthorized broker access, drift reconciliation,
and concurrent apply safety.

Identity selectors must never degrade into IP-only or process-name-only rules.
An unavailable cgroup/WFP identity primitive is a capability error.

## Explicit non-goals

- Protection after kernel/administrator compromise.
- Packet payload recording by default.
- Remote fleet control or a remote TCP API.
- TLS interception and exact website/domain blocking.
- Gateway/NAT/routing behavior in host v1.
- Custom Windows kernel callout drivers.
- Kubernetes routing or IPAM.
