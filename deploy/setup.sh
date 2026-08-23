#!/usr/bin/env bash
#
# iMorph relay node bootstrap — run ONCE on a fresh Ubuntu droplet as root.
#
#   curl -fsSL https://raw.githubusercontent.com/markalanhayton/isomorphic-turn/main/deploy/setup.sh | bash
#
# Installs Node 22 + isomorphic-turn, writes the server config, registers a
# systemd service listening on TCP 443 (already open), starts it, and prints
# the app-side ICE editor configuration.
#
set -euo pipefail

echo "==> iMorph relay node bootstrap"

# --- Node 22 (Debian/Ubuntu binary distribution, kept simple & verifiable)
if ! command -v node >/dev/null 2>&1 || [ "$(node -v | cut -d. -f1 | tr -d v)" -lt 22 ]; then
    echo "==> installing Node 22"
    curl -fsSL https://deb.nodesource.com/setup_22.x | bash -
    apt-get install -y nodejs
fi
echo "==> node $(node -v) npm $(npm --version)"

# --- isomorphic-turn (public GitHub repo; not yet on npm)
mkdir -p /opt/imorph-turn
cd /opt/imorph-turn
if [ ! -d node_modules/isomorphic-turn ]; then
    echo "==> installing isomorphic-turn"
    npm init -y >/dev/null 2>&1
    npm install github:markalanhayton/isomorphic-turn --omit=dev
fi

# --- server script (public repo — raw URLs work)
curl -fsSL -o turn-server.mjs \
  https://raw.githubusercontent.com/markalanhayton/isomorphic-turn/main/deploy/turn-server.mjs
chmod 644 turn-server.mjs

# --- credentials + config
if [ ! -f /etc/imorph-turn.env ]; then
    TURN_USERNAME="imorph"
    TURN_PASSWORD="$(openssl rand -hex 16)"
    TURN_EXTERNAL_IP="$(curl -fsSL https://api.ipify.org)"
    cat > /etc/imorph-turn.env <<EOF
TURN_USERNAME=$TURN_USERNAME
TURN_PASSWORD=$TURN_PASSWORD
TURN_EXTERNAL_IP=$TURN_EXTERNAL_IP
EOF
    chmod 600 /etc/imorph-turn.env
fi

# --- systemd service (port 443 is already open on every VPS firewall)
cat > /etc/systemd/system/imorph-turn.service <<'EOF'
[Unit]
Description=iMorph TURN relay node (isomorphic-turn, TCP/443)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=/opt/imorph-turn
EnvironmentFile=/etc/imorph-turn.env
ExecStart=/usr/bin/node /opt/imorph-turn/turn-server.mjs
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable imorph-turn
systemctl restart imorph-turn
sleep 2

echo "==> service status"
systemctl status imorph-turn --no-pager || true
journalctl -u imorph-turn -n 20 --no-pager || true

echo
echo "==> DONE — iMorph relay node is live on TCP 443"
echo
echo "Put these in the app's Diagnostics > ICE editor > Custom STUN/TURN:"
echo "  URL:        turn:$(grep TURN_EXTERNAL_IP /etc/imorph-turn.env | cut -d= -f2):443?transport=tcp"
echo "  Username:   $(grep TURN_USERNAME /etc/imorph-turn.env | cut -d= -f2)"
echo "  Credential: $(grep TURN_PASSWORD /etc/imorph-turn.env | cut -d= -f2)"
echo
echo "Credentials live in /etc/imorph-turn.env (root-only)."