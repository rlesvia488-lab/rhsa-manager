#!/usr/bin/env bash
# Installs RHSA Manager on the VM. Run as root from the folder holding rhsa-manager.jar and this deploy/ folder.
set -euo pipefail
id rhsa >/dev/null 2>&1 || useradd --system --home /opt/rhsa-manager --shell /sbin/nologin rhsa
install -d -o rhsa -g rhsa -m 750 /opt/rhsa-manager /opt/rhsa-manager/data /opt/rhsa-manager/keys
install -d -o rhsa -g rhsa -m 750 /opt/rhsa-manager/data/inbox
install -o rhsa -g rhsa -m 640 rhsa-manager.jar /opt/rhsa-manager/rhsa-manager.jar
install -d -o root -g rhsa -m 750 /etc/rhsa-manager
if [ ! -f /etc/rhsa-manager/rhsa-manager.env ]; then
  install -o rhsa -g rhsa -m 600 deploy/rhsa-manager.env.example /etc/rhsa-manager/rhsa-manager.env
  sed -i "s/^RHSA_ADMIN_PASSWORD=.*/RHSA_ADMIN_PASSWORD=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')/" /etc/rhsa-manager/rhsa-manager.env
  echo "A random admin password was written to /etc/rhsa-manager/rhsa-manager.env. Check the other settings there too."
fi
if [ ! -f /etc/rhsa-manager/application.yml ]; then
  install -o rhsa -g rhsa -m 640 deploy/application.yml.example /etc/rhsa-manager/application.yml
fi
install -m 644 deploy/rhsa-manager.service /etc/systemd/system/rhsa-manager.service
systemctl daemon-reload
if systemctl is-active --quiet rhsa-manager; then echo "Updated. Restart it with: systemctl restart rhsa-manager"; exit 0; fi
echo -e "Put the two private keys in /opt/rhsa-manager/keys/key1 and key2 (owner rhsa, mode 600),\n or read them from Vault later (Settings > Vault). Then:"
echo "  systemctl enable --now rhsa-manager"
