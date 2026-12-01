#!/usr/bin/env bash
# Захоплення трафіку в мережевому просторі контейнера + один HTTP-запит.
# Використання:  ./capture.sh <контейнер> <ім'я>
#   ./capture.sh proxy normal      -> normal.pcap
#   ./capture.sh db database       -> database.pcap
#   ./capture.sh proxy failure     -> failure.pcap
#   ./capture.sh proxy recovered   -> recovered.pcap
set -u
C="${1:?не задано назву контейнера}"
N="${2:?не задано назву файлу}"
OUT="$(pwd)/${N}.pcap"
PID=$(docker inspect -f '{{.State.Pid}}' "$C") || exit 1
rm -f "$OUT"

echo ">>> Старт tcpdump у контейнері $C (PID $PID), інтерфейс any -> $OUT"
sudo nsenter -t "$PID" -n tcpdump -i any -nn -s 0 -U -Z root -w "$OUT" >/dev/null 2>"/tmp/${N}.tcpdump.err" &
sleep 2

if [ "$C" = "proxy" ]; then
  echo ">>> Окремий DNS-запит із контейнера проксі:"
  docker exec proxy nslookup app
fi

echo ">>> Чекаємо 7 с: кеш DNS Nginx (valid=5s) має застаріти, щоб Nginx знову спитав DNS"
sleep 7

echo ">>> HTTP-запит:"
curl -i --max-time 10 http://localhost:8080/ | tee "${N}.http.txt"
echo
sleep 2

sudo pkill -INT -f "tcpdump -i any -nn -s 0 -U -Z root -w $OUT"
sleep 1
sudo chown "$USER" "$OUT" 2>/dev/null
echo ">>> Готово:"
ls -l "$OUT"
echo -n "Кількість пакетів у файлі: "
sudo tcpdump -nn -r "$OUT" 2>/dev/null | wc -l
