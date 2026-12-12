#!/bin/bash
# Fresh install of RyProx with the real installer, then the checks.
set -u
cd /root/vmtest
. src/vmtest/config
# Use public resolvers: the provider's resolver may remember that the test
# names did not exist a few minutes ago.
rm -f /etc/systemd/resolved.conf.d/vmtest.conf
systemctl disable --now systemd-resolved >/dev/null 2>&1
rm -f /etc/resolv.conf; printf 'nameserver 1.1.1.1\nnameserver 8.8.8.8\n' > /etc/resolv.conf
MYIP=$(hostname -I | awk '{print $1}')
mkdir -p "pub/$SECRET" "priv/$SECRET"
R="pub/$SECRET/results.txt"
echo "run started $(date -u +%FT%TZ) staging=$STAGING ip=$MYIP" > "$R"
say() { echo "$*" >> "$R"; echo "$*" > /dev/console; }
ufw allow 9000/tcp >/dev/null 2>&1
pgrep -f "http.server 9000" >/dev/null || (cd pub && nohup python3 -m http.server 9000 >/dev/null 2>&1 &)

say "waiting for DNS: login$NAME_SUFFIX.$BASE -> $MYIP"
for i in $(seq 1 20); do
  [ "$(getent ahostsv4 "login$NAME_SUFFIX.$BASE" | awk 'NR==1{print $1}')" = "$MYIP" ] && break
  sleep 15
done
[ "$(getent ahostsv4 "login$NAME_SUFFIX.$BASE" | awk 'NR==1{print $1}')" = "$MYIP" ] || { say "FAIL  DNS for login$NAME_SUFFIX.$BASE does not point at $MYIP"; exit 1; }
say "PASS  DNS points at this server"

docker rm -f ryprox ryprox-guacd >/dev/null 2>&1; docker volume rm ryprox-data >/dev/null 2>&1
curl -fsSL "https://raw.githubusercontent.com/RylanQ/ryprox/$INSTALLER_REF/install.sh" -o install.sh
say "Docker before the installer: $(command -v docker || echo none)"
stg=--no-staging; [ "$STAGING" = yes ] && stg=--staging
start=$(date +%s)
bash install.sh --docker --yes --version edge --signin-domain "login$NAME_SUFFIX.$BASE" --email "$EMAIL" $stg --remote-desktop --publish 9100 > install.log 2>&1
code=$?
if [ $code = 0 ]; then say "PASS  installer finished in $(( $(date +%s) - start ))s"; else say "FAIL  installer exit $code: $(tail -3 install.log | tr '\n' ' ')"; exit 1; fi
say "containers: $(docker ps --format '{{.Names}}={{.Image}}' | tr '\n' ' ')"
GW=$(docker inspect ryprox --format '{{range .NetworkSettings.Networks}}{{.Gateway}}{{end}}')
ufw allow from 172.16.0.0/12 to any port 9000:9001 proto tcp >/dev/null 2>&1
pkill -f "http.server 9001" 2>/dev/null
(cd priv && nohup python3 -m http.server 9001 --bind "$GW" >/dev/null 2>&1 &)
export NAME_SUFFIX
MYIP=$MYIP GW=$GW python3 src/vmtest/checks.py primary
