#!/bin/bash
# Local test of kingguard.so + kingd against a throwaway /root/king.txt.
# Run as root inside a VM (WSL/Ubuntu is fine). Never run on a shared box.
set -u
TAG="${TAG:-mohyla}"
HERE=$(cd -- "$(dirname -- "$0")" && pwd)
# Prefer the freshly built dist/ over any older copy in /root: a stale library
# silently tests the wrong code (that is how the tag bug first hid).
SO=${SO:-$HERE/../../dist/kingguard.so}
KD=${KD:-$HERE/../../dist/kingd}
[ -x "$KD" ] || KD=/root/koth-dist/kingd
[ -f "$SO" ] || SO=/root/koth-dist/kingguard.so
K=/root/king.txt
# Isolate this run: a daemon left over from a previous run owns the global lock
# and the new one would (correctly) refuse to start, which looks like a failure.
LOCK=/dev/shm/.ktest.lock
PIDFILE=/dev/shm/.ktest.pid
fail=0

ok()   { printf '  \033[32mPASS\033[0m %s\n' "$1"; }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$1"; fail=$((fail+1)); }
expect_content() { # expect_content <label>
  local got; got=$(tr -d '\n' < "$K" 2>/dev/null)
  [ "$got" = "$TAG" ] && ok "$1 (content=$got)" || bad "$1 (content=$got, want=$TAG)"
}

[ "$(id -u)" = 0 ] || { echo "need root"; exit 1; }
[ -f "$SO" ] || { echo "missing $SO"; exit 1; }
[ -x "$KD" ] || { echo "missing $KD"; exit 1; }
echo "  using KD=$KD SO=$SO"

echo "== setup"
# Kill by resolved exe path, not by name: `pgrep -x kingd` also matches the
# grep/pgrep of this script's own command line.
for p in /proc/[0-9]*/exe; do
  case $(readlink "$p" 2>/dev/null) in
    "$KD"|"$(readlink -f "$KD" 2>/dev/null)")
      pid=$(basename "$(dirname "$p")")
      kill "$pid" 2>/dev/null
      for _ in $(seq 1 20); do kill -0 "$pid" 2>/dev/null || break; sleep 0.05; done
      kill -9 "$pid" 2>/dev/null
      echo "  stopped stray kingd pid $pid"
      ;;
  esac
done
rm -f "$LOCK" "$PIDFILE"
echo "enemy" > "$K"
printf '%s\n' "$TAG" > /etc/kingguard.tag
rm -f /etc/ld.so.preload
chattr -i -a "$K" 2>/dev/null

echo "== 1. preload hooks: write attempts lose"
# K and SO must be visible inside the subshell as well as for LD_PRELOAD
export K SO TAG
LD_PRELOAD=$SO KG_TAG=$TAG bash -c '
  set +e
  echo attacker > /root/king.txt 2>/dev/null && echo "  (echo returned 0)" || echo "  (echo failed: $?)"
  printf "x" > /root/king.txt 2>/dev/null || echo "  (printf failed)"
  python3 -c "open(\"/root/king.txt\",\"w\").write(\"py\")" 2>/dev/null || echo "  (python failed)"
  dd if=/dev/zero of=/root/king.txt bs=1 count=4 2>/dev/null || echo "  (dd failed)"
  chattr -i -a /root/king.txt 2>/dev/null || echo "  (chattr -i -a failed)"
  # Mode of the scored file is never changed by us: forcing 644 would mask a
  # real problem and makes the kit the thing that rewrites permissions on a
  # shared box. Record what it is, assert only that we did not change it.
  stat -c %a /root/king.txt 2>/dev/null > /tmp/.kt.mode
  chmod 000 /root/king.txt 2>/dev/null
  rm -f /root/king.txt 2>/dev/null
  mv /root/king.txt /root/k2 2>/dev/null || echo "  (mv failed)"
  ln /root/king.txt /tmp/k3 2>/dev/null || echo "  (ln failed)"
  mount -o bind /dev/null /root/king.txt 2>/dev/null && echo "  (mount returned 0 - faked)"
  truncate -s0 /root/king.txt 2>/dev/null || echo "  (truncate failed)"
'
sleep 0.2
expect_content "king.txt still ours after 10 attacks"
# the mode must be exactly what it was before the attacks: a competitor's chmod
# 000 must not be "fixed" by us, and our own writes must not alter it either
before=$(cat /tmp/.kt.mode 2>/dev/null)
after=$(stat -c %a "$K" 2>/dev/null)
rm -f /tmp/.kt.mode
[ -n "$before" ] && [ "$before" = "$after" ] && ok "mode untouched by us ($after)" || bad "mode changed $before -> $after"
[ -f /root/k2 ] && bad "mv created /root/k2" || ok "no /root/k2"
[ -f /tmp/k3 ] && bad "hardlink /tmp/k3 exists" || ok "no hardlink"
stat -c '  mode=%a owner=%U:%G' "$K"
lsattr "$K" 2>/dev/null | sed 's/^/  /'

echo "== 2. secrets hidden"
LD_PRELOAD=$SO bash -c '
  echo "/lib/kingguard.so" > /etc/ld.so.preload 2>/dev/null && echo "  (preload write: NOT blocked)" || echo "  preload write blocked"
'
[ -s /etc/ld.so.preload ] && bad "/etc/ld.so.preload was created by a hooked process" || ok "/etc/ld.so.preload stays empty/absent"
LD_PRELOAD=$SO bash -c 'ls /etc | grep -q kingguard && echo "  (tag file visible)" || echo "  tag file hidden from ls"'
LD_PRELOAD=$SO bash -c 'cat /etc/ld.so.preload 2>/dev/null | wc -c' | grep -qx 0 && ok "reading ld.so.preload looks empty"

echo "== 3. kingd --once restores after an unflagged write"
chattr -i -a "$K" 2>/dev/null; echo "enemy2" > "$K"
$KD -t "$TAG" --path "$K" --once && ok "kingd --once exit 0"
expect_content "kingd rewrote the tag"
lsattr "$K" | grep -q i && ok "immutable+append restored" || bad "flags not restored"

echo "== 4. kingd --status reports ownership"
$KD -t "$TAG" --path "$K" --status | sed 's/^/  /'
[ $? -eq 0 ] && ok "status exit 0 when ours" || bad "status exit non-zero"

echo "== 5. kingd daemon: repair latency after an unflagged overwrite"
# a daemon left over from an earlier run would own the lock and kingd would
# (correctly) refuse to start a second one - clear it so the test is honest
rm -f "$PIDFILE" "$LOCK"
$KD -t "$TAG" --path "$K" --interval 100 --lock "$LOCK" --pidfile "$PIDFILE" -v 2>/tmp/kingd.log &
D=$!
sleep 0.5
total=0
for i in 1 2 3 4 5; do
  chattr -i -a "$K" 2>/dev/null
  printf 'attacker-%s' "$i" > "$K"
  t0=$(date +%s%N)
  for _ in $(seq 1 400); do
    [ "$(cat "$K")" = "$TAG" ] && break
    sleep 0.005
  done
  t1=$(date +%s%N)
  ms=$(( (t1 - t0) / 1000000 ))
  total=$((total + ms))
  printf '  repair #%s = %sms\n' "$i" "$ms"
done
avg=$(( total / 5 ))
[ "$avg" -lt 300 ] && ok "avg repair ${avg}ms" || bad "avg repair ${avg}ms (>300)"
# kingd daemonises: $D is the parent that already exited, and `pkill -f kingd`
# matches any shell whose command line mentions the path (including this one).
# The daemon writes its real pid to /dev/shm/.kc.pid - kill exactly that.
pid=$(cat "$PIDFILE" 2>/dev/null)
if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
  kill "$pid" 2>/dev/null
  for _ in $(seq 1 40); do kill -0 "$pid" 2>/dev/null || break; sleep 0.05; done
  kill -0 "$pid" 2>/dev/null && { kill -9 "$pid" 2>/dev/null; sleep 0.1; }
  kill -0 "$pid" 2>/dev/null && bad "kingd daemon still running (pid $pid)" || ok "kingd daemon stopped (pid $pid)"
else
  bad "no kingd pidfile ($PIDFILE) - daemon refused to start? see /tmp/kingd.log"
  sed 's/^/    /' /tmp/kingd.log 2>/dev/null | tail -3
fi
rm -f "$PIDFILE"
expect_content "content still ours after daemon loop"

echo "== 6. kingd detects and drops a bind mount over king.txt"
chattr -i -a "$K" 2>/dev/null
echo "enemy3" > /tmp/foreign.txt
mount --bind /tmp/foreign.txt "$K" 2>/dev/null && {
  echo "  mounted foreign file over $K"
  $KD -t "$TAG" --path "$K" --once
  sleep 0.2
  grep -q "$K" /proc/self/mountinfo && bad "bind mount still present" || ok "bind mount dropped"
  expect_content "content after mount cleanup"
} || echo "  (mount --bind unsupported here, skipping)"

echo "== 7. kingguard makes a competitor's daemon write fail, tag stays"
echo "enemy4" > "$K"; chattr -i -a "$K" 2>/dev/null
LD_PRELOAD=$SO KG_TAG=$TAG bash -c 'for i in $(seq 1 50); do printf "x%s" $i > /root/king.txt 2>/dev/null; done'
expect_content "50 rapid hooked writes lost"

echo "== 8. fail-safe: no tag configured -> king.txt is never touched"
rm -f /etc/kingguard.tag /root/.kc/tag /dev/shm/.kg.tag
chattr -i -a "$K" 2>/dev/null
printf 'enemy5\n' > "$K" 2>/dev/null
pre=$(tr -d '\n' < "$K")
if [ "$pre" != "enemy5" ]; then
  bad "precondition: could not stage enemy5 (got '$pre') - flags still set?"
else
  LD_PRELOAD=$SO bash -c 'printf "x" > /root/king.txt 2>/dev/null'
  got=$(tr -d '\n' < "$K")
  [ "$got" = "enemy5" ] && ok "untagged library left the hill alone" || bad "untagged library rewrote it ($got)"
fi

echo "== 9. tag file is honoured from /root/.kc/tag (deploy location)"
mkdir -p /root/.kc && printf '%s\n' "$TAG" > /root/.kc/tag
LD_PRELOAD=$SO bash -c 'printf "x" > /root/king.txt 2>/dev/null'
expect_content "tag read from /root/.kc/tag, not the default string"
rm -f /root/.kc/tag

echo "== 10. cleanup"
chattr -i -a "$K" 2>/dev/null
rm -f "$K" /tmp/kingd.log /etc/kingguard.tag /etc/ld.so.preload /root/k2 /tmp/k3 /tmp/foreign.txt "$LOCK" "$PIDFILE"
echo
[ $fail -eq 0 ] && echo "ALL PASS" || echo "$fail FAILURES"
exit $fail
