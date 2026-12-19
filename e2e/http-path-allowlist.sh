#!/bin/sh
set -eu

workdir=$(mktemp -d)
canary=network-sandbox-canary.invalid

stop_proxy() {
  kill "$nfa_pid" 2>/dev/null || true
  wait "$nfa_pid" 2>/dev/null || true
}

cleanup() {
  stop_proxy
  rm -rf "$workdir"
}

start_proxy() {
  ./nfa proxy --dns=false --listen-address 127.0.0.1:0 \
    --canary-domain "$canary" --control-socket "$workdir/control.sock" \
    "$@" >"$workdir/nfa.log" 2>&1 &
  nfa_pid=$!
  trap cleanup EXIT
  for _ in $(seq 1 50); do
    proxy_address=$(sed -n 's/.*\[nfa\] proxy listening on //p' "$workdir/nfa.log")
    if [ -n "$proxy_address" ]; then
      proxy_url="http://$proxy_address"
      return
    fi
    if ! kill -0 "$nfa_pid" 2>/dev/null; then break; fi
    sleep 0.1
  done
  cat "$workdir/nfa.log" >&2
  exit 1
}

check_path() {
  expected=$1
  request_path=$2
  actual=$(curl -sS --max-time 5 --noproxy '' --proxy "$proxy_url" --path-as-is \
    -o /dev/null -w '%{http_code}' "http://$canary$request_path")
  if [ "$actual" != "$expected" ]; then
    printf '%s returned %s, expected %s\n' "$request_path" "$actual" "$expected" >&2
    cat "$workdir/nfa.log" >&2
    exit 1
  fi
  printf '%s -> %s\n' "$request_path" "$actual"
}

start_proxy --allowed-domains "$canary/API/"
check_path 204 /API
check_path 204 /API/child?sort=asc
check_path 403 /
check_path 403 /API-other
check_path 403 /api/child
check_path 403 /API/../outside
check_path 403 /API%2Fchild
check_path 403 /API//child

connect_status=$(curl -s --max-time 5 --noproxy '' --proxy "$proxy_url" \
  -o /dev/null -w '%{http_connect}' "https://$canary/API" || true)
if [ "$connect_status" != 403 ]; then
  printf 'CONNECT returned %s, expected 403\n' "$connect_status" >&2
  exit 1
fi
printf 'CONNECT -> %s\n' "$connect_status"

stop_proxy
start_proxy --allowed-domains "$canary"
check_path 204 /
check_path 204 /outside

stop_proxy
start_proxy --allowed-domains "$canary/API" --count-mode
check_path 204 /outside
