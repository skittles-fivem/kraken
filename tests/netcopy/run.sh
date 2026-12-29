#!/usr/bin/env bash
# Runs the tests side by side (one after another they take 7 minutes, mostly waiting): each is a process with a
# network, a /data and a temporary folder of its own. Needs root, samba, unshare (util-linux) and ip (iproute2).
# Usage: run.sh [tests at once, 8]; NETCOPY_TIMES=1 lists the seconds each took.
set -euo pipefail
cd "$(dirname "$0")"
bin=$(cargo test --locked --no-run --message-format=json | python3 -c '
import json, sys
print([e for e in (json.loads(l).get("executable") for l in sys.stdin if l.startswith("{")) if e][-1])')
work=$(mktemp -d /tmp/nc.XXXXXX)
sudo mkdir -p /data
export bin work

one() {
  d=$work/$1; mkdir -p "$d/t"
  # /data is a mount in this test's namespace only. TMPDIR is on it: a test renames between the two.
  if sudo NETCOPY_REQUIRE_SMBD=1 TMPDIR=/data/t timeout 280 unshare -m -n sh -c \
    'ip link set lo up && mount --bind "$1" /data && exec "$2" --exact "$3"' sh "$d" "$bin" "$2" > "$work/$1.log" 2>&1 \
    && grep -q "^test result: ok. 1 passed" "$work/$1.log"; then
    echo "ok ${SECONDS}s $2"
  else
    echo "FAILED ${SECONDS}s $2"
    exit 1
  fi
}
export -f one

# The longest first, or the last one started would be waited for alone. child_*: run by other tests.
slow='hung_server|a_stop_during|rest_mode|sweep|crash|past_4|outage'
all=$("$bin" --list | sed -n 's/: test$//p' | grep -v '::child_')
list=$( (grep -E "$slow" <<< "$all"; grep -vE "$slow" <<< "$all") | nl -w1 -s' ')
rc=0
xargs -P "${1:-8}" -L1 bash -c 'one "$0" "$1"' <<< "$list" > "$work/results" || rc=$?
[ -n "${NETCOPY_TIMES:-}" ] && sort -k2 -rn "$work/results"
n=$(wc -l <<< "$list"); ok=$(grep -c '^ok ' "$work/results" || true)
echo "$ok of $n tests passed"
if [ "$rc" != 0 ] || [ "$ok" != "$n" ]; then
  grep '^FAILED' "$work/results" || true
  while read -r i t; do grep -q "^ok [0-9]*s $t\$" "$work/results" || { echo "=== $t"; tail -60 "$work/$i.log"; }; done <<< "$list"
  exit 1
fi
