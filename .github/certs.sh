#!/usr/bin/env bash
# Checks both root lists of src/net.rs (src/ca) against GitHub's live servers, as strictly as openssl can: each has to
# lead from what a server sends to a self-signed root. Kraken Mount can't update itself when this fails.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d); trap 'rm -r "$tmp"' EXIT
python3 - "$tmp" <<'P'
import re, sys
lists = re.findall(r'^    ca!\((.*?)\),', open('src/net.rs').read(), re.M)
assert len(lists) == 2, lists
for i, l in enumerate(lists):
    open(f'{sys.argv[1]}/{i}.pem', 'w').write(''.join(open(f'src/ca/{n}.pem').read() for n in re.findall(r'"([^"]+)"', l)))
P
rc=0
for host in ${HOSTS:-api.github.com github.com release-assets.githubusercontent.com}; do
  for i in 0 1; do
    out=$(for _ in 1 2 3; do timeout 20 openssl s_client -connect "$host:443" -servername "$host" -verify_hostname "$host" \
      -no-CApath -no-CAstore -CAfile "$tmp/$i.pem" ${PROXY:+-proxy "$PROXY"} < /dev/null 2>&1 && break; sleep 3; done) || true
    # A connection that ends before the certificate came also says "0 (ok)": look for the certificate too.
    if grep -q 'BEGIN CERTIFICATE' <<< "$out" && grep -q 'Verify return code: 0 (ok)' <<< "$out"; then echo "ok   $host, list $i"
    else echo "FAIL $host, list $i"; rc=1; fi
  done
  grep -E '^ *[0-9]+ s:|^ *i:' <<< "$out" || true
done
exit $rc
