#!/usr/bin/env bash
set -euo pipefail

# Provision WebQila Python runtime on OCI Compute (Oracle Linux 9 / Ubuntu ARM64)
APP_USER="webqila"
APP_DIR="/opt/webqila"
ETC_DIR="/etc/webqila"
LOG_DIR="/var/log/webqila"

if ! id "$APP_USER" >/dev/null 2>&1; then
  sudo useradd --system --create-home --shell /usr/sbin/nologin "$APP_USER"
fi

sudo mkdir -p "$APP_DIR" "$ETC_DIR" "$LOG_DIR"
sudo chown -R "$APP_USER:$APP_USER" "$APP_DIR" "$LOG_DIR"

python3 -m venv "$APP_DIR/venv"
"$APP_DIR/venv/bin/pip" install --upgrade pip
"$APP_DIR/venv/bin/pip" install -r backend/requirements.txt

if [ ! -f "$ETC_DIR/webqila.env" ]; then
  sudo cp .env.example "$ETC_DIR/webqila.env"
  sudo chown root:"$APP_USER" "$ETC_DIR/webqila.env"
  sudo chmod 640 "$ETC_DIR/webqila.env"
  echo "Created $ETC_DIR/webqila.env — replace all placeholder values before starting service."
fi

echo "Environment setup complete. Set WEBQILA_ENV=production and WEBQILA_ALLOW_PRIVATE_LAB_TARGETS=false before launch."
