#!/usr/bin/env bash
# Встановлює tshark/dumpcap, створює віртуальне середовище Python і ставить залежності.
set -e
cd "$(dirname "$0")"
sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq tshark python3-venv python3-pip
python3 -m venv .venv
.venv/bin/pip install -q -r requirements.txt
mkdir -p captures logs
echo "Готово. tshark: $(tshark --version | head -1)"
