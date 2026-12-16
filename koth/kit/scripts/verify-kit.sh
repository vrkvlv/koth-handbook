#!/bin/bash
# verify-kit.sh — full verification run of the kit inside the Kali VM.
#
#   bash verify-kit.sh            # normalize + build + root tests in a container
#
# Runs on Kali (or any Linux with docker/podman). The tests need root and they
# genuinely write /root/king.txt and /etc/ld.so.preload, so they run inside a
# throwaway container rather than on the VM itself.
set -eu
# run from the repo root: the build and the tests use repo-relative paths
cd "$(dirname "$0")/.."

echo "== line endings"
./scripts/normalize.sh --check

echo "== -h працює і з файлу, і з пайпа (скрипт приходить по stdin)"
bad=0
for f in src/persist/deploy.sh src/monitor/kothmon.sh scripts/kothscan.sh \
         scripts/teamenv.sh scripts/push.sh scripts/install-tools.sh; do
  bash "$f" -h >/dev/null 2>&1 || { echo "  -h from file FAILED: $f"; bad=1; }
  cat "$f" | bash -s -- -h >/dev/null 2>&1 || { echo "  -h via pipe FAILED: $f"; bad=1; }
done
[ "$bad" = 0 ] && echo "  all -h OK" || exit 1

echo "== build (host)"
./build.sh | tail -2

if command -v docker >/dev/null 2>&1 || command -v podman >/dev/null 2>&1; then
  echo "== root tests (container)"
  docker run --rm --privileged -v "$PWD:/w" -w /w ubuntu:24.04 bash -lc '
    apt-get -qq update >/dev/null 2>&1
    apt-get -qq install -y gcc libc6-dev python3 >/dev/null 2>&1
    ./build.sh >/dev/null 2>&1
    TAG=${TAG:-mohyla} bash src/king/test-king.sh 2>&1 | grep -E "PASS|FAIL|ALL PASS|FAILURES"
  ' 2>&1 | grep -v "Emulate Docker CLI"
else
  echo "== root tests (host, must be root)"
  [ "$(id -u)" = 0 ] && TAG=${TAG:-mohyla} bash src/king/test-king.sh || echo "skipped: not root, no docker"
fi
