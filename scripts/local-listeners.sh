#!/usr/bin/env bash
# 本机监听端口与进程归属采集脚本（Linux / macOS，只读）。
# 用法：bash scripts/local-listeners.sh local-listeners.json
# 输出 JSON：{ "os": {...}, "listeners": [ {port, address, bind, pid, processName, service, exePath, fileVersion, product, company}, ... ] }
# 供 asset_scan 的 localListenersPath 在无法直接采集本机时使用（纯数组或 {os, listeners} 均可）。
set -u

OUT="${1:-local-listeners.json}"
OS_JSON='null'

if [ -r /etc/os-release ] && [ -z "${OSTYPE:-}" -o "${OSTYPE#darwin}" = "$OSTYPE" ]; then
  # shellcheck disable=SC1091
  . /etc/os-release 2>/dev/null || true
  id_esc=$(printf '%s' "${ID:-}" | tr -d '"\\')
  name_esc=$(printf '%s' "${NAME:-${ID:-}}" | tr -d '"\\')
  ver_esc=$(printf '%s' "${VERSION_ID:-}" | tr -d '"\\')
  OS_JSON=$(printf '{"family":"linux","id":"%s","name":"%s","version":"%s"}' "$id_esc" "$name_esc" "$ver_esc")
fi

ROWS=""
emit() {
  # port address bind pid process
  local port="$1" addr="$2" bind="$3" pid="$4" proc="$5"
  local row
  row=$(printf '{"port":%s,"address":"%s","bind":"%s","pid":%s,"processName":"%s","service":null,"exePath":null,"fileVersion":"","product":"","company":""}' \
    "$port" "$addr" "$bind" "$pid" "$proc")
  if [ -z "$ROWS" ]; then ROWS="$row"; else ROWS="$ROWS,$row"; fi
}

if command -v ss >/dev/null 2>&1; then
  while read -r _state _recv _send local_addr _peer rest; do
    [ -z "${local_addr:-}" ] && continue
    port="${local_addr##*:}"
    host="${local_addr%:*}"
    case "$port" in ''|*[!0-9]*) continue ;; esac
    proc="unknown"
    pid=0
    case "$rest" in
      *users:*)
        p=$(printf '%s' "$rest" | sed -n 's/.*("\([^"]*\)",pid=\([0-9]*\).*/\2 \1/p' | head -n1)
        if [ -n "$p" ]; then pid="${p%% *}"; proc="${p#* }"; fi
        ;;
    esac
    bind="specific"
    case "$host" in
      0.0.0.0|'*'|'[::]'|::) bind="all" ;;
      127.*|'[::1]'|::1) bind="loopback" ;;
    esac
    emit "$port" "$host" "$bind" "$pid" "$proc"
  done < <(ss -H -ltnp 2>/dev/null)
elif command -v lsof >/dev/null 2>&1; then
  while read -r cmd pid _user _fd _type _dev _size _off _node name; do
    [ -z "${name:-}" ] && continue
    port="${name##*:}"
    host="${name%:*}"
    case "$port" in ''|*[!0-9]*) continue ;; esac
    bind="specific"
    case "$host" in
      0.0.0.0|'*'|'[::]'|::) bind="all" ;;
      127.*|'[::1]'|::1) bind="loopback" ;;
    esac
    emit "$port" "$host" "$bind" "${pid:-0}" "${cmd:-unknown}"
  done < <(lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | tail -n +2)
fi

if [ -z "$ROWS" ]; then
  printf '{"os":%s,"listeners":[]}\n' "$OS_JSON" > "$OUT"
  echo "未采集到监听端口：当前系统缺少可用的 ss / lsof，或没有权限查看。" >&2
  exit 1
fi

printf '{"os":%s,"listeners":[%s]}\n' "$OS_JSON" "$ROWS" > "$OUT"
