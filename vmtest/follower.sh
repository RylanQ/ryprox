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
command -v docker >/dev/null || { curl -fsSL https://get.docker.com | sh > docker-install.log 2>&1; say "installed Docker (exit $?)"; }
docker rm -f ryprox ryprox-connect >/dev/null 2>&1; docker volume rm ryprox-data >/dev/null 2>&1
curl -fsSL https://raw.githubusercontent.com/RylanQ/ryprox/main/install.sh -o install.sh
bash install.sh --docker --yes --version edge --follow "$FOLLOW_URL" --follow-token "$FOLLOW_TOKEN" --no-remote-desktop > install.log 2>&1
say "follower install exit $?: $(tail -2 install.log | tr '\n' ' ')"
docker run -d --name ryprox-connect --restart unless-stopped --network host \
  -e RYPROX_SERVER="$SITE_SERVER" -e RYPROX_TOKEN="$SITE_TOKEN" -e RYPROX_ALLOW=127.0.0.1 ghcr.io/rylanq/ryprox:edge connect
sleep 20
say "follower: $(docker ps --format '{{.Names}}:{{.Status}}' | tr '\n' ' ')"
say "ryprox log: $(docker logs --tail 4 ryprox 2>&1 | cut -c1-240 | tr '\n' '|')"
say "connector log: $(docker logs --tail 4 ryprox-connect 2>&1 | cut -c1-240 | tr '\n' '|')"
