#!/usr/bin/env bash
set -euo pipefail

REPO_URL="https://github.com/iliya-Developer/Dns-Private.git"
INSTALL_DIR="/opt/dns-private"

if [ "$(id -u)" -ne 0 ]; then
  echo "Please run as root (e.g. curl -fsSL ... | sudo bash)"
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq git python3 python3-venv python3-pip curl openssl

if [ -d "$INSTALL_DIR/.git" ]; then
  git -C "$INSTALL_DIR" pull --ff-only
else
  rm -rf "$INSTALL_DIR"
  git clone --depth 1 "$REPO_URL" "$INSTALL_DIR"
fi

python3 -m venv "$INSTALL_DIR/.venv"
"$INSTALL_DIR/.venv/bin/pip" install --upgrade pip -q
"$INSTALL_DIR/.venv/bin/pip" install -r "$INSTALL_DIR/requirements.txt" -q

cat > /usr/local/bin/dns-private <<'EOF'
#!/usr/bin/env bash
exec /opt/dns-private/.venv/bin/python3 /opt/dns-private/Private-DNS.py "$@"
EOF
chmod +x /usr/local/bin/dns-private

echo "Installed Dns-Private to $INSTALL_DIR"
echo "Run 'dns-private' to open the interactive menu, or 'dns-private --install' for unattended setup."
