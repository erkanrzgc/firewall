# Changelog

All notable changes will be documented here. The project follows SemVer for
pre-1.0 releases (`v0.y.z`).

## [Unreleased]

### Added

- Go audit/control-plane foundation.
- Typed v1 policy, schema, deterministic planning and revision store.
- Confirmation timeout and rollback state machine.
- CLI, optional local web console, socket inventory, packet metadata observation,
  and bounded TCP connect scan.
- Draft local protobuf API contract and security/community documentation.
- nftables enforcement backend (`--enforcer=nftables`): atomic batch apply,
  conntrack states, rate limits, per-rule logging and counters, drift
  fingerprinting, and `policy simulate` dry-run via `nft -c`.
- Dynamic guard (fail2ban-style) daemon `firewall-guard` with journald and log
  file sources, YAML pattern rules, whitelist, and kernel-timeout bans.
- `stats`, `policy drift`, `guard status|unban`, and `backup|restore` commands.
- Systemd unit files for the agent and guard daemons.

### Fixed

- IPv6 packet metadata capture now walks extension headers (RFC 8200).
- QinQ double-VLAN tag handling in Ethernet packet parsing.
- Validation no longer records invalid precedence-zero rules into the duplicate
  map, and reports out-of-range precedence consistently.
- `status` no longer swallows reconciliation errors.
- `go.mod` pinned to a released Go toolchain version.

### Removed

- Python/PyQt, NFQUEUE, iptables cleanup-on-exit and WinDivert prototype.
- Legacy banner, runtime logs and provenance-unclear image asset.
