#!/usr/bin/env bash
# Runs on a fresh Ubuntu 24.04 droplet as root: installs a Haystash storage node behind Caddy
# (automatic HTTPS). Idempotent. Usage: node-setup.sh <node name> <public hostname>
# Expects /root/haystash-node, /root/haystash-node-ctl, /root/control.pub and /root/caddy.sh
# (the production server scripts: Caddy 2.10+ from Caddy's repository, post-quantum TLS) uploaded
# beforehand.
set -euo pipefail
NAME=$1 HOST=$2
export DEBIAN_FRONTEND=noninteractive

bash /root/caddy.sh
if ! command -v sqlite3 >/dev/null || ! command -v ufw >/dev/null; then
  apt-get update -q
  apt-get install -yq sqlite3 ufw >/dev/null
fi

id haystash >/dev/null 2>&1 || useradd --system --home-dir /var/lib/haystash-node --shell /usr/sbin/nologin haystash
install -d -o haystash -g haystash -m 700 /var/lib/haystash-node
install -m 755 /root/haystash-node /usr/local/bin/haystash-node
install -m 755 /root/haystash-node-ctl /usr/local/bin/haystash-node-ctl
touch /etc/haystash-node.env && chmod 600 /etc/haystash-node.env

cat > /etc/systemd/system/haystash-node.service <<EOF
[Unit]
Description=Haystash storage node ($NAME)
After=network-online.target
Wants=network-online.target

[Service]
User=haystash
Group=haystash
EnvironmentFile=/etc/haystash-node.env
ExecStart=/usr/local/bin/haystash-node --name $NAME --data /var/lib/haystash-node --listen 127.0.0.1:7401 --trust-forwarded
Restart=always
RestartSec=1
LimitNOFILE=65536
# Hardening: the node needs its data directory and the network, nothing else.
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
ReadWritePaths=/var/lib/haystash-node

[Install]
WantedBy=multi-user.target
EOF

# Caddy terminates TLS (Let's Encrypt) and sets X-Forwarded-For to the real client address,
# overwriting anything the client sent, so the node's per-IP rate limit can't be spoofed.
cat > /etc/caddy/Caddyfile <<EOF
$HOST {
	encode zstd gzip
	reverse_proxy 127.0.0.1:7401 {
		header_up X-Forwarded-For {remote_host}
	}
}
EOF

# The control key may only run haystash-node-ctl (stop | start | scan).
touch /root/.ssh/authorized_keys
grep -q 'haystash-network-control' /root/.ssh/authorized_keys ||
  echo "command=\"/usr/local/bin/haystash-node-ctl\",restrict $(cat /root/control.pub)" >> /root/.ssh/authorized_keys

# Host firewall (the DigitalOcean cloud firewall is the first layer).
ufw --force reset >/dev/null
ufw default deny incoming >/dev/null
ufw allow 22/tcp >/dev/null && ufw allow 80/tcp >/dev/null && ufw allow 443/tcp >/dev/null
ufw --force enable >/dev/null

systemctl daemon-reload
systemctl enable --now haystash-node >/dev/null 2>&1
systemctl restart haystash-node
systemctl enable caddy >/dev/null 2>&1
systemctl reload caddy || systemctl restart caddy
echo "node $NAME ready at https://$HOST"
