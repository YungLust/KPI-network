#!/usr/bin/env bash
# Підрахунок №1: SYN без ACK (нові TCP-з'єднання) від кожного джерела.  Запуск: ./syn_per_src.sh lr5_v41.pcap
PCAP=${1:?pcap}
echo "Кількість SYN (без ACK) за джерелами, спадання:"
TZ=UTC tshark -r "$PCAP" -Y 'tcp.flags.syn==1 && tcp.flags.ack==0' -T fields -e ip.src 2>/dev/null | sort | uniq -c | sort -rn | head -10
echo; echo "Джерела, де SYN понад 10 разів перевищує медіану (кандидати у сканери/flood):"
TZ=UTC tshark -r "$PCAP" -Y 'tcp.flags.syn==1 && tcp.flags.ack==0' -T fields -e ip.src 2>/dev/null | python3 -c "
import sys,collections,statistics
c=collections.Counter(l.strip() for l in sys.stdin if l.strip()); m=statistics.median(c.values())
for ip,n in c.most_common():
    if n>10*m: print(n,ip,'(медіана по джерелах =',m,')')
"
