## Summary

Describe the user-visible and security impact.

## Verification

- [ ] `gofmt` is clean
- [ ] `go vet ./...`
- [ ] `go test -race ./...`
- [ ] Policy/schema/protobuf changes stay synchronized
- [ ] No live host firewall was modified by tests
- [ ] Documentation describes only shipped behavior

## Security checklist

- [ ] Unsupported semantics fail explicitly
- [ ] Inputs, queues, events, maps and response bodies remain bounded
- [ ] Rollback and last-known-good behavior is covered
- [ ] Foreign firewall/eBPF state is left untouched
