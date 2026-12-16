#!/bin/bash
# remote-scan-test.sh — run kothscan against a throwaway local webserver on Kali.
# Proves the pipeline end to end without touching any real target.
set -u
WS=/tmp/ws-$$
RUN=/tmp/run-$$
mkdir -p "$WS"
printf '<html>ok</html>\n' >"$WS/index.html"
printf 'SECRET=1\n' >"$WS/.env"
mkdir -p "$WS/admin" && printf 'admin\n' >"$WS/admin/index.html"

python3 -m http.server 8899 --directory "$WS" >/dev/null 2>&1 &
SRV=$!
sleep 1.5

cd ~/bestctf-koth || exit 1
echo "=== scan"
./dist/kothscan.sh -H 127.0.0.1 -u http://127.0.0.1:8899 -b web -o "$RUN" 2>&1 | tail -18
echo
echo "=== summarize"
./dist/summarize.sh "$RUN" 2>&1 | head -28

kill $SRV 2>/dev/null
rm -rf "$WS" "$RUN"
