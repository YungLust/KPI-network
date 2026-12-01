#!/usr/bin/env bash
# Додаткове завдання, п.1-3: резервна копія + заміна порту застосунку 8000 -> 8080.
# Запускати з папки проєкту (де nginx.conf).
set -e
[ -f nginx.conf.good ] || cp nginx.conf nginx.conf.good      # п.1: копія справної конфігурації
echo ">>> Резервна копія: nginx.conf.good"

sed 's#http://app:8000#http://app:8080#' nginx.conf.good > /tmp/nginx.conf.bad
# ВАЖЛИВО: cat > зберігає inode файла, а sed -i його замінює,
# і тоді контейнер (bind-mount одного файла) продовжить бачити СТАРУ конфігурацію.
cat /tmp/nginx.conf.bad > nginx.conf

echo ">>> Різниця (було -> стало):"
diff nginx.conf.good nginx.conf || true
echo ">>> Те, що бачить контейнер проксі:"
docker exec proxy grep -n upstream /etc/nginx/conf.d/default.conf
echo ">>> nginx -t:"
docker exec proxy nginx -t
echo ">>> nginx -s reload:"
docker exec proxy nginx -s reload
