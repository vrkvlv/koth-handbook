#!/bin/bash
# normalize.sh — strip CRLF from every source file in the kit.
#
#   ./scripts/normalize.sh            # fix in place
#   ./scripts/normalize.sh --check    # exit 1 if any file has CRLF
#
# Needed because files edited on Windows pick up CRLF and then bash fails with
# "$'\r': command not found" — including inside build.sh itself, which cannot
# heal its own shebang line while it is being parsed.
set -eu
HERE=$(cd -- "$(dirname -- "$0")/.." && pwd)
CHECK=0
TARGET=""
case "${1:-}" in -h|--help)
  cat <<'USAGE'
normalize.sh — прибрати CRLF зі скриптів kit'а
  (без аргументів)      виправити всі файли kit'а
  --check               лише перевірити, exit 1 якщо є CRLF
  --file PATH           один файл (з --check — лише перевірити)
USAGE
  exit 0 ;;
esac
while [ $# -gt 0 ]; do
  case $1 in
    --check) CHECK=1; shift ;;
    --file) TARGET=$2; shift 2 ;;
    *) shift ;;
  esac
done
# --file: перевірити один файл (потрібно для CI й для перевірки чужих скриптів)
if [ -n "$TARGET" ]; then
  if grep -qU $'\r' "$TARGET" 2>/dev/null; then
    if [ "$CHECK" = 1 ]; then echo "CRLF: $TARGET"; exit 1; fi
    sed -i 's/\r$//' "$TARGET"; echo "fixed: $TARGET"; exit 0
  fi
  [ "$CHECK" = 1 ] && echo "LF: $TARGET"
  exit 0
fi
bad=0

while IFS= read -r f; do
  case $f in *.sh|*.c|*.h|*.ps1|*.md|*.py) ;; *) continue ;; esac
  if grep -qU $'\r' "$f" 2>/dev/null; then
    if [ "$CHECK" = 1 ]; then
      echo "CRLF: $f"
      bad=1
    else
      sed -i 's/\r$//' "$f"
      echo "fixed: $f"
    fi
  fi
done <<EOF
$(find "$HERE" -xdev -type f \( -name '*.sh' -o -name '*.c' -o -name '*.h' -o -name '*.ps1' -o -name '*.md' -o -name '*.py' \) \
    -not -path '*/dist/*' -not -path '/proc/*' -not -path '/sys/*' 2>/dev/null)
EOF

if [ "$CHECK" = 1 ] && [ "$bad" = 1 ]; then
  echo "run: $0" >&2
  exit 1
fi
[ "$CHECK" = 1 ] && echo "all LF"
exit 0
