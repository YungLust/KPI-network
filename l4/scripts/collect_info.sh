#!/usr/bin/env bash
# Збирає ключові дані проєкту ЛР1 в одному виводі (для скриншота №3).
# Запускати з папки проєкту: ./collect_info.sh
echo "=== Контейнери та їхні IP-адреси по мережах ==="
docker inspect -f '{{.Name}}   {{range $k,$v := .NetworkSettings.Networks}}{{$k}}={{$v.IPAddress}}   {{end}}' \
  proxy db $(docker ps --filter name=lab1-app --format '{{.Names}}')
echo
echo "=== Порти, що слухають у контейнерах застосунку ==="
for c in $(docker ps --filter name=lab1-app --format '{{.Names}}'); do
  echo "--- $c (hostname: $(docker exec $c hostname))"
  docker exec "$c" netstat -tln
done
echo
echo "=== Порт хоста -> проксі ==="
docker port proxy
echo
echo "=== Операція Redis у коді застосунку ==="
grep -n "incr\|@app.route" app/app.py
echo
echo "=== Рядок із портом застосунку в nginx.conf ==="
grep -n "upstream" nginx.conf
