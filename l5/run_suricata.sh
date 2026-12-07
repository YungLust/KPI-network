#!/usr/bin/env bash
# П.8: офлайн-аналіз Suricata. Запуск: ./run_suricata.sh lr5_v41.pcap
# Результати: out_et (ET Open, EXTERNAL_NET за замовчуванням), out_et_any (EXTERNAL_NET=any), out_custom (власні правила)
PCAP=${1:?pcap}; export TZ=UTC
echo "== HOME_NET / EXTERNAL_NET у suricata.yaml =="; grep -nE '^\s+(HOME_NET|EXTERNAL_NET):' /etc/suricata/suricata.yaml
sudo suricata-update                                 # завантажити ET Open (потрібен інтернет)
sudo suricata-update list-sources >/dev/null
mkdir -p out_et out_et_any out_custom
sudo suricata -c /etc/suricata/suricata.yaml -r "$PCAP" -l out_et     --runmode single -k none
sudo suricata -c /etc/suricata/suricata.yaml -r "$PCAP" -l out_et_any --runmode single -k none --set vars.address-groups.EXTERNAL_NET=any
sudo suricata -c /etc/suricata/suricata.yaml -S "$PWD/lab5_local.rules" -r "$PCAP" -l out_custom --runmode single -k none
for d in out_et out_et_any out_custom; do echo; echo "=== $d ==="; python3 eve_summary.py $d/eve.json; done
