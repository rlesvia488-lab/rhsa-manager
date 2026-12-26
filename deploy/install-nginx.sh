#!/usr/bin/env bash
# Optional: nginx in front, with the pages in nginx and the jar as backend. Run as root after install.sh, from the same folder.
set -euo pipefail
command -v nginx >/dev/null || { echo "Install nginx first: dnf install nginx"; exit 1; }
command -v unzip >/dev/null || { echo "Install unzip first: dnf install unzip"; exit 1; }
web=/usr/share/nginx/rhsa-manager
rm -rf "$web.new" && install -d -m 755 "$web.new"
unzip -q rhsa-manager-web.zip -d "$web.new"
chmod -R a+rX "$web.new"
rm -rf "$web" && mv "$web.new" "$web"
crt=/etc/pki/nginx/rhsa-manager.crt; key=/etc/pki/nginx/private/rhsa-manager.key
if [ ! -f "$crt" ]; then
  install -d -m 755 /etc/pki/nginx && install -d -m 700 /etc/pki/nginx/private
  openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=$(hostname -f 2>/dev/null || uname -n)" -keyout "$key" -out "$crt" 2>/dev/null
  echo "Made a temporary certificate. Replace $crt and $key with one from your CA."
fi
conf=/etc/nginx/conf.d/rhsa-manager.conf
[ -f $conf ] || install -m 644 deploy/nginx/rhsa-manager.conf $conf
# A file from version 3.0 stays as you changed it, but must also pass the WSO2 sign-in to the app
if ! grep -q 'oauth2/' $conf; then
  sed -i.before-3.1 -e 's#login$|logout$|#login$|login/|logout$|oauth2/|#' -e 's#^\( *\)proxy_read_timeout#\1proxy_buffer_size 16k;\n\1proxy_buffers 8 16k;\n&#' $conf
  grep -q 'oauth2/' $conf || echo "Add login/ and oauth2/ to the backend location in $conf yourself, see deploy/nginx/rhsa-manager.conf"
fi
# The jar answers nginx only, and knows that the user is on https
env=/etc/rhsa-manager/rhsa-manager.env
for line in RHSA_BIND=127.0.0.1 RHSA_BEHIND_PROXY=native; do
  if grep -q "^#\?${line%%=*}=" "$env"; then sed -i "s|^#\?${line%%=*}=.*|$line|" "$env"; else echo "$line" >> "$env"; fi
done
if command -v restorecon >/dev/null; then restorecon -R "$web" /etc/pki/nginx || true; fi
if command -v setsebool >/dev/null && command -v getenforce >/dev/null && [ "$(getenforce)" != Disabled ]; then setsebool -P httpd_can_network_connect 1; fi
nginx -t
echo "Now run:"
echo "  systemctl restart rhsa-manager && systemctl enable --now nginx && systemctl reload nginx"
