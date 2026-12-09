#!/bin/bash
# Second server: follows the primary, and runs a site connector in front of
# a small service that only listens on this machine.
set -u
cd /root/vmtest
# Use public resolvers: the provider's resolver may remember that the test
# names did not exist a few minutes ago.
rm -f /etc/systemd/resolved.conf.d/vmtest.conf
systemctl disable --now systemd-resolved >/dev/null 2>&1
rm -f /etc/resolv.conf; printf 'nameserver 1.1.1.1\nnameserver 8.8.8.8\n' > /etc/resolv.conf
mkdir -p "pub/$SECRET"; R="pub/$SECRET/results.txt"; echo "follower run started $(date -u +%FT%TZ)" > "$R"
say() { echo "$*" > /dev/console; echo "$*" >> "$R"; }
ufw allow 9000/tcp >/dev/null 2>&1
pgrep -f "http.server 9000" >/dev/null || (cd pub && nohup python3 -m http.server 9000 >/dev/null 2>&1 &)
. src/vmtest/config
if [ "${FOLLOWER_MODE:-}" = diag ]; then
  say "--- diag $(date -u +%T)"
  say "listening: $(ss -ltn | grep -E ':(80|443|9000) ' | tr -s ' ' | cut -c1-60 | tr '\n' '|')"
  say "docker port: $(docker port ryprox | tr '\n' '|')"
  say "docker ps: $(docker ps -a --format '{{.Names}}:{{.Status}}' | tr '\n' ' ')"
  say "ufw: $(ufw status | head -14 | tr -s ' ' | tr '\n' '|')"
  say "local https: $(curl -sk -o /dev/null -w '%{http_code}' --resolve "pub.$BASE:443:127.0.0.1" "https://pub.$BASE/$SECRET/results.txt" 2>&1)"
  say "own ip https: $(curl -sk -o /dev/null -w '%{http_code}' --resolve "pub.$BASE:443:$(hostname -I | awk '{print $1}')" "https://pub.$BASE/$SECRET/results.txt" 2>&1 | tail -c 80)"
  say "iptables 443: $(iptables -S 2>/dev/null | grep -E 'dport 443|REJECT' | head -5 | tr '\n' '|') nat: $(iptables -t nat -S 2>/dev/null | grep -E '443' | head -3 | tr '\n' '|')"
  say "ryprox log: $(docker logs --tail 12 ryprox 2>&1 | cut -c1-220 | tr '\n' '|')"
  exit 0
fi
k=""; [ "$STAGING" = yes ] && k=-k
for i in $(seq 1 120); do
  curl -fsS $k "https://handoff.$BASE/$SECRET/follow.env" -o follow.env && break
  sleep 15
done
[ -s follow.env ] || { say "FAIL  could not fetch the hand-over file from the primary"; exit 1; }
. ./follow.env
mkdir -p home && echo "hello from the second server" > home/index.html
pgrep -f "http.server 9002" >/dev/null || (cd home && nohup python3 -m http.server 9002 --bind 127.0.0.1 >/dev/null 2>&1 &)
curl -fsSL https://github.com/RylanQ/ryprox/releases/latest/download/install.sh -o install.sh
say "Docker on this server: $(command -v docker || echo none) (installing RyProx as a system service)"
bash install.sh --native --yes --follow "$FOLLOW_URL" --follow-token "$FOLLOW_TOKEN" > install.log 2>&1
say "follower install exit $?: $(grep -E 'Error|✓' install.log | tail -4 | tr '\n' ' ')"
BIN=$(command -v ryprox || echo /usr/local/bin/ryprox)
systemctl stop ryprox-connect 2>/dev/null; systemctl reset-failed ryprox-connect 2>/dev/null
systemd-run --unit=ryprox-connect --setenv=RYPROX_SERVER="$SITE_SERVER" --setenv=RYPROX_TOKEN="$SITE_TOKEN" --setenv=RYPROX_ALLOW=127.0.0.1 "$BIN" connect
sleep 20
say "version: $($BIN version 2>&1 | head -1)  service: $(systemctl is-active ryprox)  connector: $(systemctl is-active ryprox-connect)"
say "firewall: $(ufw status | grep -E '^(80|443)' | tr -s ' ' | tr '\n' '|')"
say "ryprox log: $(journalctl -u ryprox -n 4 --no-pager -o cat 2>&1 | cut -c1-220 | tr '\n' '|')"
say "connector log: $(journalctl -u ryprox-connect -n 3 --no-pager -o cat 2>&1 | cut -c1-220 | tr '\n' '|')"
