#!/bin/bash
# Runs on a throwaway test server. Watches this branch and re-runs a step
# when its number in vmtest/config changes. Settings come from /root/vmtest.env.
set -u
. /root/vmtest.env
export ROLE BASE SECRET EMAIL DEBIAN_FRONTEND=noninteractive
mkdir -p /root/vmtest && cd /root/vmtest
declare -A done_at
last=""
while true; do
  sha=$(curl -fsS -H 'Accept: application/vnd.github.sha' https://api.github.com/repos/RylanQ/ryprox/commits/vm-test || true)
  if [ ${#sha} = 40 ] && [ "$sha" != "$last" ]; then
    rm -rf src && mkdir src && curl -fsSL "https://codeload.github.com/RylanQ/ryprox/tar.gz/$sha" | tar xz -C src --strip-components=1 && last=$sha
    . src/vmtest/config
    export STAGING
    if [ "$ROLE" = primary ]; then steps="primary:$RUN_PRIMARY peer:$RUN_PEER"; else steps="follower:$RUN_FOLLOWER"; fi
    for s in $steps; do
      name=${s%%:*}; n=${s##*:}
      if [ "$n" != 0 ] && [ "${done_at[$name]:-}" != "$n" ]; then
        done_at[$name]=$n
        echo "=== $(date -u +%T) $name run $n ($sha)" | tee /dev/console
        bash "src/vmtest/$name.sh" > "log-$name-$n.txt" 2>&1
        echo "=== $(date -u +%T) $name run $n finished: exit $?" | tee /dev/console
      fi
    done
  fi
  sleep 60
done
