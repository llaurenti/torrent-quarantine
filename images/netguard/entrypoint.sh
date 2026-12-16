#!/bin/sh
set -eu

nft -f /etc/netguard/egress.nft
nft list table ip netguard >/dev/null

sleep_pid=""
cleanup() {
    if [ -n "$sleep_pid" ]; then
        kill "$sleep_pid" 2>/dev/null || true
    fi
    exit 0
}

trap cleanup TERM INT

while true; do
    sleep 3600 &
    sleep_pid=$!
    wait "$sleep_pid" || true
done
