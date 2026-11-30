#!/usr/bin/env bash
# Керований збій: зупиняє db проєкту ЛР1, чекає на тригери, запускає db і чекає на закриття проблем.
LAB1_DIR="/home/artur/SIMT/l1"
LOG="$(cd "$(dirname "$0")" && pwd)/experiment.log"
cd "$LAB1_DIR" || { echo "Не знайдено $LAB1_DIR"; exit 1; }
: > "$LOG"
echo "STOP $(date +%s)" >> "$LOG"
echo "$(date +%H:%M:%S)  зупиняю db"; docker compose stop db
echo "$(date +%H:%M:%S)  відповідь застосунку: HTTP $(curl -s -o /dev/null -w '%{http_code}' http://localhost:8080/)"
echo "чекаємо 90c хвилину, поки Zabbix виявить збій ..."; sleep 90
echo "START $(date +%s)" >> "$LOG"
echo "$(date +%H:%M:%S)  запускаю db"; docker compose start db
echo "чекаємо 90c , поки проблеми закриються ..."; sleep 90
echo "$(date +%H:%M:%S)  відповідь застосунку: HTTP $(curl -s -o /dev/null -w '%{http_code}' http://localhost:8080/)"
echo "Готово!"
