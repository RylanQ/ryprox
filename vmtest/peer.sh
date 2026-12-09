#!/bin/bash
# Checks that need the second server. Runs on the primary.
cd /root/vmtest
MYIP=$(hostname -I | awk '{print $1}') GW=$(docker inspect ryprox --format '{{range .NetworkSettings.Networks}}{{.Gateway}}{{end}}') python3 src/vmtest/checks.py peer
