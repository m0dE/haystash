#!/usr/bin/env bash
# Runs on a fresh Ubuntu 24.04 droplet as root: installs the app server (homepage, docs,
# network status, todo example, Casefile and its Key Gate) behind Caddy. Idempotent.
# Usage: app-setup.sh <public hostname> <demo password>
# Expects /root/casefile, /root/web.tar.gz, /root/network.json and /root/caddy.sh
# (the production server scripts: Caddy 2.10+ from Caddy's repository, post-quantum TLS) uploaded
# beforehand.
set -euo pipefail
HOST=$1 PASSWORD=$2
export DEBIAN_FRONTEND=noninteractive

bash /root/caddy.sh
if ! command -v ufw >/dev/null; then
  apt-get update -q
  apt-get install -yq ufw >/dev/null
fi
id casefile >/dev/null 2>&1 || useradd --system --home-dir /var/lib/casefile --shell /usr/sbin/nologin casefile
install -d -o casefile -g casefile -m 700 /var/lib/casefile
install -d -m 755 /opt/haystash/web /etc/haystash
install -m 755 /root/casefile /usr/local/bin/casefile
install -m 644 /root/network.json /etc/haystash/network.json
rm -rf /opt/haystash/web.new && mkdir -p /opt/haystash/web.new && tar -xzf /root/web.tar.gz -C /opt/haystash/web.new
rm -rf /opt/haystash/web.old && mv /opt/haystash/web /opt/haystash/web.old && mv /opt/haystash/web.new /opt/haystash/web && rm -rf /opt/haystash/web.old

cat > /etc/systemd/system/casefile.service <<'EOF'
[Unit]
Description=Haystash app server (site, todo, Casefile + Key Gate)
After=network-online.target
Wants=network-online.target

[Service]
User=casefile
Group=casefile
ExecStart=/usr/local/bin/casefile --port 7300 --listen 127.0.0.1 --data /var/lib/casefile --web /opt/haystash/web --network /etc/haystash/network.json --trust-forwarded
Restart=always
RestartSec=1
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ReadWritePaths=/var/lib/casefile

[Install]
WantedBy=multi-user.target
EOF

# Public: homepage, docs, demos, network status, the todo example and the SDK, and Casefile's
# user app with its shared demo accounts (listed on /demos), whose API and Key Gate authenticate
# every call themselves exactly as a production deployment would. Private, behind the operator's
# password: the admin console and everything that hands out admin powers or controls the demo.
# Basic auth can't cover the admin API itself: its calls carry their own x-admin-token.
HASH=$(caddy hash-password --plaintext "$PASSWORD")
cat > /etc/caddy/Caddyfile <<EOF
$HOST {
	encode zstd gzip
	@private {
		path /casefile/admin /admin /api/dev/* /api/admin/* /gate/v1/admin/*
		not path /api/dev/demo
	}
	basicauth @private {
		demo $HASH
	}
	header {
		Strict-Transport-Security "max-age=31536000"
		X-Content-Type-Options nosniff
		Referrer-Policy no-referrer
	}
	reverse_proxy 127.0.0.1:7300 {
		header_up X-Forwarded-For {remote_host}
	}
}
EOF

ufw --force reset >/dev/null
ufw default deny incoming >/dev/null
ufw allow 22/tcp >/dev/null && ufw allow 80/tcp >/dev/null && ufw allow 443/tcp >/dev/null
ufw --force enable >/dev/null

systemctl daemon-reload
systemctl enable casefile >/dev/null 2>&1
systemctl restart casefile
systemctl enable caddy >/dev/null 2>&1
systemctl reload caddy || systemctl restart caddy
echo "app ready at https://$HOST"
