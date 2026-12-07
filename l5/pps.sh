#!/usr/bin/env bash
# Підрахунок №2: інтенсивність UDP-датаграм на ціль за секунду, пік і середня у вікні атаки.
# Запуск: ./pps.sh lr5_v41.pcap 10.81.223.20
PCAP=${1:?pcap}; DST=${2:?ip цілі}
F="udp && !icmp && ip.dst==$DST"
TZ=UTC tshark -r "$PCAP" -q -z io,stat,1,"$F" 2>/dev/null | python3 -c "
import sys,re
rows=[(int(m[1]),int(m[3])) for l in sys.stdin if (m:=re.match(r'\|\s*(\d+)\s*<>\s*(\d+)\s*\|\s*(\d+)\s*\|',l))]
nz=[r for r in rows if r[1]>0]
tot=sum(c for _,c in rows)
print('усього датаграм:',tot,'| перша/остання секунда (від початку дампу):',nz[0][0],nz[-1][0])
pk=max(nz,key=lambda r:r[1]); print('пік за 1 с:',pk[1],'у інтервалі',pk[0],'<>',pk[0]+1)
"
echo "межі за фільтром (кадр, epoch):"
TZ=UTC tshark -r "$PCAP" -Y "$F" -T fields -e frame.number -e frame.time_epoch 2>/dev/null | awk 'NR==1{f=$2;fn=$1} END{printf "перший %s (%s) останній %s (%s) тривалість %.3f с, середня %.1f/с\n",fn,f,$1,$2,$2-f,NR/($2-f)}'
