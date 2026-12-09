#!/bin/bash
# Checks that need the second server. Runs on the primary.
cd /root/vmtest
. src/vmtest/config
if [ "${PEER_MODE:-}" = diag ]; then
  R="pub/$SECRET/results.txt"
  echo "--- diag $(date -u +%T)" >> "$R"
  echo "to peer :80  $(curl -s --connect-timeout 6 "http://$PEER_IP/.ryprox/ping" 2>&1 | tail -c 80)" >> "$R"
  echo "to peer :443 $(curl -sv --connect-timeout 6 --resolve "pub.$BASE:443:$PEER_IP" "https://pub.$BASE/$SECRET/results.txt" 2>&1 | grep -E 'Connected|refused|SSL|subject|issuer|HTTP/|timed out' | head -8 | tr '\n' '|')" >> "$R"
  exit 0
fi
MYIP=$(hostname -I | awk '{print $1}') GW=$(docker inspect ryprox --format '{{range .NetworkSettings.Networks}}{{.Gateway}}{{end}}') python3 src/vmtest/checks.py peer
