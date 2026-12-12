#!/bin/bash
# Checks that need the second server. Runs on the primary.
cd /root/vmtest
. src/vmtest/config
if [ "${PEER_MODE:-}" = diag ]; then
  R="pub/$SECRET/results.txt"
  echo "--- diag $(date -u +%T)" >> "$R"
  for h in pub login app; do
    echo "now $h: $(curl -sv --max-time 20 "https://$h.$BASE/" 2>&1 | grep -E 'subject:|issuer:|start date|alert|error|timed out' | head -4 | tr '\n' '|')" >> "$R"
  done
  echo "cert log: $(docker logs ryprox 2>&1 | grep -iE 'certificate|acme|rate' | cut -c1-330 | head -14 | tr '\n' '|')" >> "$R"
  echo "cert log tail: $(docker logs ryprox 2>&1 | grep -iE 'certificate|acme|rate' | cut -c1-330 | tail -4 | tr '\n' '|')" >> "$R"
  echo "started: $(docker inspect ryprox --format '{{.State.StartedAt}}') restarts=$(docker inspect ryprox --format '{{.RestartCount}}')" >> "$R"
  exit 0
fi
export NAME_SUFFIX
MYIP=$(hostname -I | awk '{print $1}') GW=$(docker inspect ryprox --format '{{range .NetworkSettings.Networks}}{{.Gateway}}{{end}}') python3 src/vmtest/checks.py peer
