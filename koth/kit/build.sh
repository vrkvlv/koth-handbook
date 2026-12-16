#!/bin/bash
# build.sh — compile the whole kit, all static.
#
#   ./build.sh            # build into ./dist
#   ./build.sh --check    # build and run the local tests (needs root)
#
# Static matters: an LD_PRELOAD rootkit (ours or a competitor's) cannot hook a
# static binary, so kingd/kgremove/procscan keep working on an infected box.
set -eu
HERE=$(cd -- "$(dirname -- "$0")" && pwd)
DIST=$HERE/dist
CHECK=0
[ "${1:-}" = "--check" ] && CHECK=1

# A CRLF line anywhere below breaks bash parsing before it can self-heal.
"$HERE/scripts/normalize.sh" >/dev/null 2>&1 || true

# dist/ може належати root (після sudo-прогону тестів) — тоді build падає з
# "Permission denied". Забираємо собі, якщо можемо і якщо це не read-only.
if [ -d "$DIST" ] && [ ! -w "$DIST" ]; then
  if [ "$(id -u)" = 0 ]; then
    chown -R "$(stat -c %u:%g "$HERE")" "$DIST" 2>/dev/null || true
  else
    echo "build: $DIST не writable (належить root?)." >&2
    echo "       запусти: sudo rm -rf $DIST   або   sudo chown -R \$USER $DIST" >&2
    exit 1
  fi
fi
mkdir -p "$DIST"

CC=${CC:-gcc}
CFLAGS="-O2 -s -Wall -Wextra -fno-ident"

echo "== static binaries (musl not required; glibc static is fine for /proc work)"
$CC $CFLAGS -static -o "$DIST/kingd"    "$HERE/src/king/kingd.c"
$CC $CFLAGS -static -o "$DIST/kgremove" "$HERE/src/persist/kgremove.c"
$CC $CFLAGS -static -o "$DIST/procscan" "$HERE/src/monitor/procscan.c"

echo "== preload library (must be dynamic, that is the point)"
# shellcheck disable=SC2086
$CC $CFLAGS -shared -fPIC -o "$DIST/kingguard.so" "$HERE/src/king/kingguard.c" -ldl

echo "== scripts"
install -m 0755 "$HERE/src/persist/deploy.sh"   "$DIST/deploy.sh"
install -m 0755 "$HERE/src/monitor/kothmon.sh"  "$DIST/kothmon.sh"
# CRLF creeps in when a file is edited on Windows and then bash dies with
# "$'\r': command not found". Strip it at install time as a second line of
# defence (scripts/normalize.sh already ran at the top of this script).
for f in push.sh kothscan.sh summarize.sh install-tools.sh verify-kit.sh normalize.sh remote-scan-test.sh teamenv.sh kick.sh; do
  [ -f "$HERE/scripts/$f" ] || continue
  sed 's/\r$//' "$HERE/scripts/$f" >"$DIST/$f"
  chmod 0755 "$DIST/$f"
done
install -m 0755 "$HERE/src/king/test-king.sh" "$DIST/test-king.sh"
# every script in dist must be LF: `install` copies bytes verbatim, and a CRLF
# script dies on the target with "$'\r': command not found"
for f in "$DIST"/*.sh; do
  [ -f "$f" ] || continue
  sed 's/\r$//' "$f" >"$f.tmp" && mv "$f.tmp" "$f"
  chmod 0755 "$f"
done
[ -f "$HERE/src/monitor/kothmon.ps1" ] && install -m 0644 "$HERE/src/monitor/kothmon.ps1" "$DIST/kothmon.ps1"

echo "== sanity"
for f in kingd kgremove procscan; do
  if ! file "$DIST/$f" | grep -q 'statically linked'; then
    echo "build: $f is not static" >&2; exit 1
  fi
done
file "$DIST"/* | sed 's/^/  /'
echo
echo "dist ready: $DIST"
if [ "$CHECK" = 1 ]; then
  echo "== tests"
  if [ "$(id -u)" != 0 ]; then
    echo "build: tests need root (they rewrite /root/king.txt, chattr it, and load"
    echo "       /etc/ld.so.preload). run: sudo TAG=TEAM ./build.sh --check"
    exit 1
  fi
  TAG=${TAG:-mohyla} bash "$HERE/src/king/test-king.sh"
fi
