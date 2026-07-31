# Design influences

This project is independent and does not copy Cloudflare source code, product
branding, or proprietary rule data. It adopts several publicly documented
control-plane patterns:

- Ordered TCP/UDP network policies with explicit selectors and actions.
- Combining network attributes with identity and device/workload context.
- Audit/verification before enforcement rollout.
- Protected management access and rollback paths that reduce operator lockout.

The host implementation differs materially: decisions are local, no traffic is
sent to Cloudflare, no HTTP/TLS proxy is installed, and workload selectors map to
cgroup/systemd/container/pod or WFP application/user identity.

References:

- <https://developers.cloudflare.com/cloudflare-one/traffic-policies/network-policies/>
- <https://developers.cloudflare.com/cloudflare-one/traffic-policies/>
- <https://developers.cloudflare.com/cloudflare-one/traffic-policies/global-policies/>
