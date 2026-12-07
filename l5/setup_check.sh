#!/usr/bin/env bash
# П.1 завдання: версії, SHA-256 та capinfos. Запуск: ./setup_check.sh lr5_v41.pcap  (поруч має лежати SHA256SUMS)
PCAP=${1:?pcap}
export TZ=UTC
echo "== ОС ==";            lsb_release -d 2>/dev/null || cat /etc/os-release | head -2; uname -r
echo "== Wireshark/tshark =="; tshark --version | head -1; wireshark --version 2>/dev/null | head -1
echo "== Suricata ==";      suricata -V
echo "== ET Open (suricata-update) =="; suricata-update list-sources 2>/dev/null | grep -A3 -i "et/open" | head -5
ls -l --time-style=long-iso /var/lib/suricata/rules/suricata.rules 2>/dev/null
grep -m1 -E "^# Generated|ET Open|Version" /var/lib/suricata/rules/suricata.rules 2>/dev/null
echo "== SHA-256 ==";       sha256sum "$PCAP"; grep "$(basename $PCAP)" SHA256SUMS 2>/dev/null
sha256sum -c --ignore-missing SHA256SUMS 2>/dev/null
echo "== capinfos =="; capinfos "$PCAP"
