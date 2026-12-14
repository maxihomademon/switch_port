#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
docker compose version >/dev/null
docker info >/dev/null
case "${1:-setup}" in
 setup|demo) ;;
 *) echo "Используйте bash start.sh или bash start.sh demo" >&2; exit 1 ;;
esac
if [[ -f portline-amd64.tar.gz ]] && [[ "$(uname -m)" == x86_64 ]]; then
  sha256sum -c SHA256SUMS
  docker load -i portline-amd64.tar.gz
else
  docker compose build
fi
if [[ "${1:-setup}" == demo ]]; then
  echo 'Демо с отдельным томом. Остановите его перед запуском рабочей панели на том же порту.'
  docker compose -p portline-demo up -d --no-build --wait
  echo 'Остановить демо: docker compose -p portline-demo down'
else
  docker compose run --rm --no-deps panel python setup_panel.py
  docker compose up -d --no-build --force-recreate --wait
fi
echo "Адрес по умолчанию на этом сервере: http://127.0.0.1:${PANEL_PORT:-3000}"
