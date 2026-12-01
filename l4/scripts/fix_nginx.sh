#!/usr/bin/env bash
# Додаткове завдання, п.6: відновлення справної конфігурації.
set -e
cat nginx.conf.good > nginx.conf
echo ">>> Порівняння з резервною копією (порожній вивід = файли однакові):"
diff nginx.conf.good nginx.conf && echo "(різниці немає)"
echo ">>> Те, що бачить контейнер проксі:"
docker exec proxy grep -n upstream /etc/nginx/conf.d/default.conf
echo ">>> nginx -t:"
docker exec proxy nginx -t
echo ">>> nginx -s reload:"
docker exec proxy nginx -s reload
