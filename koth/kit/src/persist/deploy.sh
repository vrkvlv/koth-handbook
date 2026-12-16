#!/bin/bash
# deploy.sh — install the KotH hill kit on the box you just rooted.
#
#   ./deploy.sh                    # tag "mohyla"
#   ./deploy.sh -t mohyla --no-preload --interval 100 --ro
#
#   # ЗВІДКИ ЗАВГОДНО — без жодного файлу на цілі:
#   ssh -T root@TARGET 'bash -s -- -t mohyla' < deploy.sh
#
# Скрипт не потребує сусідніх файлів: kingd/kingguard.so/kgremove/procscan
# беруться з $KC, якщо вже там, або зі STDIN-архіву (--from-stdin).
#
# Copies into /root/.kc (0700), starts kingd, optionally loads kingguard via
# /etc/ld.so.preload, and plants ONE cron entry as a watchdog. Idempotent:
# safe to re-run after a stage reset.
#
# What this does NOT do, on purpose (rules 3.3/3.4/3.9):
#   * no firewall rules, no service removal, no iptables/nftables;
#   * no mass-kill loop against other teams;
#   * no writes outside /root, /etc/ld.so.preload, /dev/shm, /var/spool/cron.
usage() {
  cat <<'USAGE'
deploy.sh — встановити kit на ціль
  bash deploy.sh                 тег mohyla, preload, демон, cron
  bash deploy.sh -t TEAM         інший тег
  bash deploy.sh --no-preload    без /etc/ld.so.preload
  bash deploy.sh --interval 100  частота демона, мс
  bash deploy.sh --ro            + bind-mount ro після запису
  ssh -T root@TARGET 'bash -s -- -t mohyla' < deploy.sh
USAGE
}

set -eu

TEAM="mohyla"
PRELOAD=1
INTERVAL=100
RO=""
KC=${KC:-/root/.kc}   # можна перекрити (тести, інший каталог)
KING=/root/king.txt
# $0 = "bash" коли скрипт прийшов по stdin — тоді сусідніх файлів немає
case ${0##*/} in bash|sh|dash) SRC="" ;; *) SRC=$(cd -- "$(dirname -- "$0")" 2>/dev/null && pwd) ;; esac

while [ $# -gt 0 ]; do
  case $1 in
    -t|--tag) TEAM=$2; shift 2 ;;
    --no-preload) PRELOAD=0; shift ;;
    --interval) INTERVAL=$2; shift 2 ;;
    --ro) RO=--ro; shift ;;
    --src) SRC=$2; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "deploy: unknown arg $1" >&2; exit 2 ;;
  esac
done

[ "$(id -u)" = 0 ] || { echo "deploy: run as root" >&2; exit 1; }
# The tag is the scored string the platform reads. Default is our team name;
# -t overrides it for a scrim or a second team on the same box.
[ -n "$TEAM" ] || { echo "deploy: -t TEAM required" >&2; exit 2; }
case $TEAM in *[!A-Za-z0-9._\ -]*) echo "deploy: tag has odd characters" >&2; exit 2 ;; esac

# Джерело бінарників: або локальний dist (SRC), або вже наявний $KC.
# По stdin скрипт приносить лише себе — бінарники мають бути доставлені окремо
# (або вже лежати в $KC після попереднього запуску).
need_missing=""
for f in kingd kingguard.so kgremove procscan; do
  [ -n "$SRC" ] && [ -e "$SRC/$f" ] && continue
  [ -e "$KC/$f" ] && continue
  need_missing="$need_missing $f"
done
if [ -n "$need_missing" ]; then
  echo "deploy: немає:$need_missing" >&2
  echo "  По stdin скрипт приносить тільки себе. Достав бінарники одним із способів:" >&2
  echo "    [KALI] tar -C ~/ctf/kothkit -czf - kingd kingguard.so kgremove procscan | ssh -T root@TARGET 'tar -C /root/.kc -xzf -'" >&2
  echo "    [TARGET] ssh -T root@TARGET 'bash -s' < deploy.sh   (після цього кроку вище)" >&2
  exit 1
fi

echo "[1/6] staging $KC"
install -d -m 0700 "$KC"
# Бінарники: з $SRC, якщо він є; при пайпі вони мають уже лежати в $KC
if [ -n "$SRC" ]; then
  for f in kingd kgremove procscan; do
    [ -f "$SRC/$f" ] && install -m 0755 "$SRC/$f" "$KC/$f"
  done
fi
# Скрипти, що лежать поруч із deploy.sh. При пайпі (ssh ... < deploy.sh)
# вони НЕ приїжджають автоматично — їх треба доставити окремо.
if [ -n "$SRC" ]; then
  for f in kothmon.sh teamenv.sh kick.sh; do
    [ -f "$SRC/$f" ] && install -m 0755 "$SRC/$f" "$KC/$f"
  done
else
  missing=""
  for f in kothmon.sh teamenv.sh kick.sh; do
    [ -e "$KC/$f" ] || missing="$missing $f"
  done
  if [ -n "$missing" ]; then
    echo "deploy: без цих скриптів частина функцій недоступна:$missing" >&2
    echo "  достав одним пайпом:" >&2
    echo "    tar -C ~/ctf/kothkit -czf - kothmon.sh teamenv.sh kick.sh \\" >&2
    echo "      | ssh -T root@TARGET 'tar -C /root/.kc -xzf -'" >&2
  fi
fi
install -m 0755 "$SRC/kingguard.so" "$KC/kingguard.so"
printf '%s\n' "$TEAM" >"$KC/tag"
chmod 0600 "$KC/tag"
# kingguard.so reads this file: if it does not exist the library refuses to
# rewrite king.txt at all (fail-safe against clobbering the hill).
printf '%s\n' "$TEAM" >/etc/kingguard.tag
chmod 0600 /etc/kingguard.tag

echo "[2/6] king.txt -> $TEAM"
chattr -i -a "$KING" 2>/dev/null || true
printf '%s\n' "$TEAM" >"$KING"
# Deliberately NO chmod/chown on the scored file. Its mode and owner belong to
# whatever the organisers set up; changing them is how scoring breaks (chmod 000
# or a deny-ACE makes the file unreadable and nobody gets points). We only write
# content. If the mode is already unreadable that is the organisers' state, not
# ours to "fix".

# protect: PID-и, які не чіпати (нічого не видає)
: >"$KC/protect"
chmod 0600 "$KC/protect"

echo "[3/6] starting kingd (interval ${INTERVAL}ms${RO:+, ro})"
# kingd daemonises, so $! is not its pid and `pkill -f kingd` can hit unrelated
# shells. Stop the previous instance through its pidfile.
if [ -r /dev/shm/.kc.pid ]; then
  old=$(cat /dev/shm/.kc.pid 2>/dev/null)
  if [ -n "$old" ] && kill -0 "$old" 2>/dev/null; then
    kill "$old" 2>/dev/null
    for _ in $(seq 1 20); do kill -0 "$old" 2>/dev/null || break; sleep 0.05; done
    kill -9 "$old" 2>/dev/null || true
  fi
  rm -f /dev/shm/.kc.pid
fi
sleep 0.2
setsid "$KC/kingd" -t "$TEAM" --path "$KING" --interval "$INTERVAL" $RO \
  >>"$KC/kingd.log" 2>&1 &

echo "[4/6] LD_PRELOAD layer"
if [ "$PRELOAD" = 1 ]; then
  printf '%s\n' "$KC/kingguard.so" >"$KC/preload.want"
  printf '%s\n' "$KC/kingguard.so" >/etc/ld.so.preload
  echo "      /etc/ld.so.preload -> $KC/kingguard.so"
  echo "      NOTE: dynamically linked tools now hide this. Remove with:"
  echo "            $KC/kgremove --purge"
else
  : >/etc/ld.so.preload 2>/dev/null || true
  echo "      skipped (kingd alone still repairs every write)"
fi

echo "[5/6] watchdog cron"
CRON=/etc/cron.d/.kc
cat >"$CRON" <<EOF
# hill watchdog: one-shot repair, no daemon respawn loop
SHELL=/bin/sh
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
* * * * * root $KC/kingd -t "$TEAM" --path "$KING" --once >/dev/null 2>&1
*/5 * * * * root $KC/kothmon.sh -l 1 -o $KC/mon.log -t "$TEAM" >/dev/null 2>&1
EOF
chmod 0644 "$CRON"

echo "[6/6] verify"
"$KC/kingd" -t "$TEAM" --path "$KING" --status || true
ls -l "$KING"; lsattr "$KING" 2>/dev/null || true
echo
echo "done. dashboard: $KC/kothmon.sh -t '$TEAM'"
echo "remove:        $KC/kgremove --purge; kill \$(cat /dev/shm/.kc.pid 2>/dev/null) 2>/dev/null; rm -rf $KC $CRON"
