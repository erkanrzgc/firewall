#!/usr/bin/env bash
# Install firewall binaries, systemd units, and example assets.
# Usage: sudo ./scripts/install.sh [--enforcer nftables]
set -euo pipefail

PREFIX="${PREFIX:-/usr/local}"
STATE_DIR="/var/lib/firewall"
CONFIG_DIR="/etc/firewall"
ENFORCER="${ENFORCER:-nftables}"

if [[ "${EUID}" -ne 0 ]]; then
    echo "error: run with sudo or as root" >&2
    exit 1
fi

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "==> Building binaries"
make -C "${REPO_DIR}" build

echo "==> Installing binaries to ${PREFIX}/bin"
install -d -m 0755 "${PREFIX}/bin"
for b in firewall-cli firewall-agent firewall-enforcer firewall-guard firewall-web; do
    install -m 0755 "${REPO_DIR}/bin/${b}" "${PREFIX}/bin/${b}"
done

echo "==> Installing assets"
install -d -m 0755 "${PREFIX}/lib/firewall"
cp -r "${REPO_DIR}"/schema "${REPO_DIR}"/examples "${REPO_DIR}"/deploy "${PREFIX}/lib/firewall/" 2>/dev/null || true

echo "==> Creating state and config directories"
install -d -m 0750 -o root -g root "${STATE_DIR}"
install -d -m 0750 -o root -g root "${CONFIG_DIR}"
if [[ ! -f "${CONFIG_DIR}/guard.yaml" ]]; then
    install -m 0644 "${REPO_DIR}/examples/guard.yaml" "${CONFIG_DIR}/guard.yaml"
fi

echo "==> Installing systemd units"
install -d -m 0755 /etc/systemd/system
for unit in firewall-agent firewall-guard; do
    install -m 0644 "${REPO_DIR}/deploy/systemd/${unit}.service" "/etc/systemd/system/${unit}.service"
done
systemctl daemon-reload

echo
echo "Firewall installed."
echo
echo "To enable the agent (drift detection + reconciliation):"
echo "  sudo systemctl enable --now firewall-agent"
echo
echo "To enable the dynamic guard (fail2ban-style):"
echo "  sudo systemctl enable --now firewall-guard"
echo
echo "Verify enforcement capabilities:"
echo "  sudo ${PREFIX}/bin/firewall-cli --enforcer=${ENFORCER} doctor"
echo "  sudo ${PREFIX}/bin/firewall-cli --enforcer=${ENFORCER} capabilities"
