#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
umask 077
action=${1:-setup}
case "$action" in
  demo)
    export PORTLINE_MODE=demo PORTLINE_ENV_FILE=.env.demo-empty BIND_IP=127.0.0.1
    ;;
  migrate)
    if [[ -e .env || -L .env ]]; then
      echo 'Файл .env уже есть. Перенос отменён, чтобы сохранить ваши настройки.' >&2
      exit 1
    fi
    ;;
  setup|check|diagnose)
    if [[ ! -f .env ]]; then
      echo 'Сначала выполните cp .env.example .env, chmod 600 .env и заполните .env.' >&2
      echo 'Для переноса с прежней версии используйте bash start.sh migrate.' >&2
      exit 1
    fi
    chmod 600 .env
    export PORTLINE_MODE=live PORTLINE_ENV_FILE=.env
    ;;
  *) echo "Используйте bash start.sh, bash start.sh check, bash start.sh diagnose, bash start.sh demo или bash start.sh migrate" >&2; exit 1 ;;
esac
docker compose version >/dev/null
docker info >/dev/null
if [[ -f portline-env-amd64.tar.gz && "$(uname -m)" == x86_64 ]]; then
  sha256sum -c SHA256SUMS
  docker load -i portline-env-amd64.tar.gz
else
  docker compose build
fi
case "$action" in
  demo)
    docker compose -p portline-demo up -d --no-build --wait
    echo 'Остановить демо: docker compose -p portline-demo down'
    ;;
  migrate)
    tmp=$(mktemp .env.migrate.XXXXXX)
    trap 'unlink "$tmp"' EXIT
    docker compose run --rm --no-deps -T panel python setup_panel.py migrate > "$tmp"
    test -s "$tmp"
    ln "$tmp" .env
    echo 'Настройки перенесены в .env. Проверьте файл и выполните bash start.sh.'
    exit 0
    ;;
  diagnose)
    shift
    docker compose run --rm --no-deps -T panel python setup_panel.py diagnose "$@"
    exit 0
    ;;
  check)
    docker compose run --rm --no-deps -T panel python setup_panel.py check
    exit 0
    ;;
  setup)
    docker compose run --rm --no-deps panel python setup_panel.py
    docker compose up -d --no-build --force-recreate --wait
    ;;
esac
echo 'Адрес панели на хосте Docker'
if [[ "$action" == demo ]]; then
  docker compose -p portline-demo port panel 3000
else
  docker compose port panel 3000
fi
