#!/usr/bin/env bash
# Створює .env з випадковими паролями та GID групи docker.
set -e
cd "$(dirname "$0")"
if [ -f .env ]; then echo ".env вже існує, нічого не змінено"; exit 0; fi
gen() { head -c 400 /dev/urandom | tr -dc 'A-Za-z0-9' | head -c 16; }
cat > .env << EOT
DOCKER_GID=$(getent group docker | cut -d: -f3)
ZBX_DB_PASSWORD=$(gen)
ZBX_ADMIN_PASSWORD=$(gen)
GRAFANA_ADMIN_PASSWORD=$(gen)
GRAFANA_ZBX_PASSWORD=$(gen)
EOT
chmod 600 .env
echo ".env створено. Переглянути паролі: cat .env"
