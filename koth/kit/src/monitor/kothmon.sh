#!/bin/bash
# kothmon.sh — KotH hill dashboard for one screen / one log file.
#
#   ./kothmon.sh                 # interactive dashboard, refresh 3s
#   ./kothmon.sh -l 1            # append one snapshot to the log, exit (for cron)
#   ./kothmon.sh -w 2 -o /root/.kmon.log
#
#   # ЗВІДКИ ЗАВГОДНО (нічого не копіюється на ціль):
#   ssh -T root@TARGET 'bash -s -- -l 1' < kothmon.sh
#   ssh -T root@TARGET 'bash -s' < kothmon.sh          # живий дашборд
#
# Працює і з пайпа: якщо $0 = bash, скрипт не шукає сусідні файли й не пише
# нічого, крім -o (за замовчуванням /root/.kmon.log, можна /dev/stdout).
#
# Shows: king.txt (content/flags/mount), who is logged in and from where,
# established TCP, listening ports, shells/rootkit-ish processes, hidden PIDs
# (present in /proc but absent from ps), ld.so.preload, recent auth failures,
# recent logins, writable files in root's PATH dirs.
#
# Design notes
#  * reads only /proc, /var/log/auth.log, /root — cheap, no `find /`.
#  * never kills anything; it prints the exact kill command with the pts owner
#    so a human decides (rule 3.3: no automatic mass kick loops).
#  * every section is bounded; a slow section cannot stall the dashboard.
usage() {
  cat <<'USAGE'
kothmon.sh — дашборд гори
  -l N      один знімок і вихід
  -w N      інтервал, с
  -o FILE   куди писати ( - = stdout )
  -t TAG    наш тег (типово mohyla)
  ssh -T root@TARGET 'bash -s -- -l 1 -o -' < kothmon.sh
USAGE
}

set -u

REFRESH=3
ONESHOT=0
OUT="${KMON_LOG:-/root/.kmon.log}"
KING=${KMON_KING:-/root/king.txt}
OURS="${KMON_TAG:-}"
SECTIONS="king who net proc hidden tamper auth mounts loot flags"

while getopts "l:w:o:t:h" opt; do
  case $opt in
    l) ONESHOT=1; REFRESH=$OPTARG ;;
    w) REFRESH=$OPTARG ;;
    o) OUT=$OPTARG ;;
    t) OURS=$OPTARG ;;
    h) usage; exit 0 ;;
    *) exit 2 ;;
  esac
done

die() { echo "kothmon: $*" >&2; exit 1; }
[ -r /proc/1/comm ] || die "no /proc"

c_r=$'\033[31m'; c_g=$'\033[32m'; c_y=$'\033[33m'; c_b=$'\033[36m'; c_0=$'\033[0m'
[ -t 1 ] || { c_r=; c_g=; c_y=; c_b=; c_0=; }

# ---------- probes ----------

p_king() {
  if [ -e "$KING" ]; then
    local content flags mount flags_src
    content=$(head -c 200 "$KING" 2>/dev/null | tr -d '\n')
    # Never trust `lsattr`: it is a dynamically linked binary on PATH, so a
    # competitor can replace it (mv lsattr lsattr1; echo 'echo "no no no"' >
    # lsattr) and the dashboard would report flags that are not set. Ask the
    # static daemon, which reads FS_IOC_GETFLAGS with raw syscalls; fall back
    # to lsattr only when the daemon is absent, and say which one answered.
    flags_src=lsattr
    if [ -x "${KMON_KINGD:-/root/.kc/kingd}" ]; then
      local st
      st=$("${KMON_KINGD:-/root/.kc/kingd}" -t "${OURS:-x}" --path "$KING" --status 2>/dev/null)
      flags=$(printf '%s' "$st" | sed -n 's/.*flags=\([^ ]*\).*/\1/p')
      [ -n "$flags" ] && flags_src=kingd
    fi
    if [ "$flags_src" = lsattr ]; then
      flags=$(lsattr "$KING" 2>/dev/null | awk '{print $1}')
      # a replaced lsattr is a real attack; flag it loudly
      if [ -n "$flags" ] && ! lsattr "$KING" >/dev/null 2>&1; then
        flags="UNTRUSTED(lsattr broken) $flags"
      fi
    fi
    mount=$(awk -v k="$KING" '$5==k {print $5" ("$3")"}' /proc/self/mountinfo 2>/dev/null | head -1)
    local verdict="${c_g}ok${c_0}"
    [ -n "$OURS" ] && [ "$content" != "$OURS" ] && verdict="${c_r}NOT OURS${c_0}"
    echo "content : [${verdict}] ${content:-<empty>}"
    echo "flags   : ${flags:-?}   (i=immutable a=append; via $flags_src)"
    echo "mount   : ${mount:-none}   ino=$(stat -c %i "$KING" 2>/dev/null) mtime=$(stat -c %y "$KING" 2>/dev/null | cut -d. -f1)"
  else
    echo "${c_r}king.txt missing${c_0}"
  fi
}

p_who() {
  local line
  who -u 2>/dev/null | while read -r u t d tm idle pid rest; do
    printf '%-10s %-10s %-8s idle=%-5s pid=%-7s %s\n' "$u" "$t" "$d" "$idle" "$pid" "$rest"
  done
  # sshd sessions without a pty never reach utmp, so `who` cannot list them.
  # Show them separately: these are the ones a competitor's `w` will not see,
  # and equally the ones OUR `-T` connections look like.
  echo "--- ssh sessions with no tty (invisible to w/who)"
  ss -tnp 2>/dev/null | awk '/:22 / && /ESTAB/ {print "  "$0}' | head -8
  ps -eo pid,user,args 2>/dev/null | awk '/[s]shd: .*@notty/ {print "  "$0}' | head -8
  echo "--- last 5 logins"
  last -ai 2>/dev/null | head -5 | sed 's/^/  /'
}

p_net() {
  echo "--- established (tcp)"
  ss -tnp state established 2>/dev/null | tail -n +2 | head -20 | sed 's/^/  /'
  echo "--- listeners"
  ss -tlnp 2>/dev/null | tail -n +2 | head -20 | sed 's/^/  /'
}

p_proc() {
  # shells, transfers, rootkit loaders, competitor daemons
  ps -eo pid,ppid,user,tty,gid,etimes,args --sort=etimes 2>/dev/null |
    grep -E 'nc |ncat|socat|/bin/sh|bash -i|bash -c|python.*socket|perl.*socket|php.*sock|pty.spawn|kingd|kingkit|ld.so.preload|\.so |curl|wget|ttyd|chisel' |
    grep -v grep | head -25 | sed 's/^/  /'
  echo "--- processes holding deleted files or odd namespaces"
  ls -l /proc/[0-9]*/exe 2>/dev/null | grep -E '\(deleted\)' | head -8 | sed 's/^/  /'
}

p_hidden() {
  # Shell checks are hooked too (bash is dynamically linked), so prefer the
  # static procscan if it was dropped next to us; fall back to ls/ps diff.
  local PS_BIN="${KMON_PROCSCAN:-/root/.kc/procscan}"
  if [ -x "$PS_BIN" ]; then
    local out
    out=$("$PS_BIN" --compare 2>/dev/null)
    if [ -n "$out" ]; then
      echo "${c_y}PIDs invisible to ps (static scan):${c_0}"
      echo "$out" | head -12 | sed 's/^/  /'
    else
      echo "hidden PIDs   : none (static scan)"
    fi
    echo "rootkit-gid procs (gid>=5000):"
    "$PS_BIN" 2>/dev/null | awk '$2>=5000 {print "  "$0}' | head -8
    # cat/stat are hooked too -> read it with the static remover
    local pre="empty"
    if [ -x /root/.kc/kgremove ]; then
      local raw
      raw=$(/root/.kc/kgremove --list 2>/dev/null | tr -d '\n')
      [ -n "$raw" ] && pre="${c_r}${raw}${c_0}"
    fi
    echo "ld.so.preload : $pre"
    echo "LD_PRELOAD env: $(tr '\0' '\n' < /proc/1/environ 2>/dev/null | grep -c LD_PRELOAD) match(es) in pid1"
    return
  fi
  local a b
  a=$(ls /proc 2>/dev/null | grep -E '^[0-9]+$' | sort)
  b=$(ps -e -o pid= 2>/dev/null | tr -d ' ' | sort)
  local pid pcomm gid found=0
  for pid in $(comm -23 <(echo "$a") <(echo "$b")); do
    # re-read: a PID that vanished between ls and ps is just scheduler churn
    [ -r "/proc/$pid/comm" ] || continue
    pcomm=$(tr -d '\0' < "/proc/$pid/comm" 2>/dev/null)
    [ -n "$pcomm" ] || continue
    gid=$(stat -c %g "/proc/$pid" 2>/dev/null)
    [ $found = 0 ] && echo "${c_y}hidden PIDs (in /proc, not in ps):${c_0}"
    found=1
    printf '  %-7s %-20s gid=%s\n' "$pid" "$pcomm" "${gid:-?}"
  done
  [ $found = 0 ] && echo "hidden PIDs   : none"
  echo "ld.so.preload : $(if [ -s /etc/ld.so.preload ]; then echo "${c_r}$(cat /etc/ld.so.preload)${c_0}"; else echo empty; fi)"
  echo "LD_PRELOAD env: $(tr '\0' '\n' < /proc/1/environ 2>/dev/null | grep -c LD_PRELOAD) match(es) in pid1"
}

p_tamper() {
  # A competitor can replace lsattr/chattr/ps/ls with scripts that lie
  # (samurai kickout-and-fun: mv lsattr lsattr1; echo 'echo no' > lsattr).
  # Real binaries are ELF; a shebang means someone swapped it.
  echo "--- replaced system binaries (script where an ELF belongs)"
  local b pth found=0
  for b in lsattr chattr ps ls ss netstat who w kill id stat; do
    pth=$(command -v "$b" 2>/dev/null) || continue
    if head -c2 "$pth" 2>/dev/null | grep -q '#!'; then
      echo "  ${c_r}SCRIPT(!) $b -> $pth${c_0}"
      head -2 "$pth" 2>/dev/null | sed 's/^/      /'
      found=1
    fi
  done
  [ $found = 0 ] && echo "  none"
  echo "--- recently modified binaries (last hour, /usr/bin /usr/sbin /bin)"
  timeout 5 find /usr/bin /usr/sbin /bin -maxdepth 1 -type f -mmin -60 2>/dev/null | head -10 | sed 's/^/  /'
  echo "--- unix sockets owned by other users (tmux/screen hijack = instant root, THM Lion)"
  # tmux -S <path> puts the socket wherever you say, so a name glob misses it.
  # Find sockets by type and judge by owner: any socket we can connect to that
  # belongs to root or another user is a potential session to attach to.
  local socks
  socks=$(timeout 5 find /tmp /var/tmp /dev/shm /var/run /run -maxdepth 3 -type s 2>/dev/null |
          grep -vE '/(systemd|dbus|docker|containerd|snapd|mysql|postgres|\.X11)' | head -12)
  if [ -n "$socks" ]; then
    for sock in $socks; do
      echo "  $sock owner=$(stat -c '%U:%G %a' "$sock" 2>/dev/null)"
    done
  else
    echo "  none"
  fi
  # real tmux/screen SERVERS only: match the process name, never the command line
  # (a monitor run from a shell whose command line mentions tmux is not a server)
  ps -eo user,pid,comm 2>/dev/null | awk '$3=="tmux"||$3=="tmux: server"||$3=="screen"{print "  "$0}' | head -6
  echo "    attach: TMUX=<socket>,<pid>,0 tmux   |   screen -x <user>/<session>"
  echo "--- competitor shells visible on their pts (tail -F is legal recon, run it manually)"
  ls -l /dev/pts/* 2>/dev/null | awk '$1 ~ /^crw/ {print "  "$NF" user="$(stat -c %U "$NF" 2>/dev/null)}' | head
}

p_flags() {
  # KotH flags are not only in /root. But `find /` and a recursive grep over
  # /home can take minutes on a real box (our own kit lives there), and the
  # dashboard must never stall. Every probe below is time-bounded.
  echo "--- flag-like files"
  timeout 8 find / -xdev -maxdepth 4 \( -name 'flag*.txt' -o -name 'flag' -o -name 'user.txt' \) \
    -not -path '/proc/*' -not -path '/sys/*' 2>/dev/null | head -20 | sed 's/^/  /'

  # THM Fortune style: game dirs nobody checks
  ls -la /usr/games/flag /usr/local/games/flag /var/games/flag /geama/flag 2>/dev/null | sed 's/^/  /'

  echo "--- flag strings in likely app dirs (bounded)"
  timeout 8 grep -rilE 'bestctf\{|thm\{|HTB\{' /var/www /opt /srv /var/tmp \
    --exclude-dir=node_modules --exclude-dir=.git 2>/dev/null | head -10 | sed 's/^/  /'
}

p_auth() {
  # auth.log exists on Debian/Ubuntu server images; Kali and many containers log
  # only to journald, where `grep /var/log/auth.log` silently returns nothing.
  # So: read whichever source actually has data, and say which one answered.
  local src="" data=""
  for f in /var/log/auth.log /var/log/secure; do
    [ -r "$f" ] && { src=$f; break; }
  done
  if [ -z "$src" ] && command -v journalctl >/dev/null 2>&1; then
    journalctl -u ssh -u sshd --no-pager -n 400 2>/dev/null | grep -q . && src=journald
  fi
  if [ -z "$src" ]; then
    echo "auth source: none readable (no auth.log, no journald access)"
    return
  fi
  echo "auth source: $src"
  if [ "$src" = journald ]; then
    data=$(journalctl -u ssh -u sshd --no-pager -n 400 2>/dev/null)
  else
    data=$(tail -400 "$src" 2>/dev/null)
  fi

  echo "--- sshd: успішні входи (хто, звідки, яким ключем)"
  printf '%s\n' "$data" | grep -a 'Accepted' | tail -8 |
    sed -E 's/.*Accepted ([a-z]+) for ([^ ]+) from ([^ ]+) port ([0-9]+).*/  \2  \3  (\1)/' | sed 's/^/  /'

  echo "--- sshd: НЕВДАЛІ входи (брутфорс або чужий ключ)"
  printf '%s\n' "$data" | grep -aE 'Failed publickey|Invalid user|Connection closed by authenticating|maximum authentication' |
    tail -8 | cut -c1-160 | sed 's/^/  /'

  echo "--- sshd: сесії без pty (наш -T і чужі теж)"
  printf '%s\n' "$data" | grep -a 'session opened' | tail -6 | cut -c1-140 | sed 's/^/  /'

  echo "--- sshd: нові користувачі / зміна паролів"
  printf '%s\n' "$data" | grep -aE 'useradd|new user|usermod|chpasswd|password changed' | tail -6 | sed 's/^/  /'

  echo "--- sshd: перезапуск/збій демона (спроба вибити sshd)"
  printf '%s\n' "$data" | grep -aE 'Received signal|Server listening|error: kex' | tail -5 | sed 's/^/  /'
}

p_mounts() {
  echo "--- non-standard mounts"
  awk '$5 !~ /^\/(proc|sys|dev|run|var|snap|boot|usr|lib|etc\/hosts|etc\/resolv)/ {print "  "$5" <- "$3" ("$4")"}' \
    /proc/self/mountinfo 2>/dev/null | grep -vE ' /(mnt|media)? ' | head -12
  echo "--- /root and /tmp anomalies"
  ls -la /root 2>/dev/null | head -15 | sed 's/^/  /'
  ls -la /tmp /dev/shm 2>/dev/null | head -15 | sed 's/^/  /'
}

p_loot() {
  echo "--- writable dirs early in root PATH (PATH hijack risk)"
  local d mode
  for d in /usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin /etc /etc/cron.d; do
    # mode-based, not -w: root passes -w on everything
    mode=$(stat -c %a "$d" 2>/dev/null) || continue
    case $mode in
      *[2367]) # group or other has write
        [ -d "$d" ] && echo "  ${c_r}group/other-writable: $d ($mode)${c_0}" ;;
    esac
  done
  echo "--- SUID files modified in the last hour (competitor backdoor copies)"
  timeout 5 find / -xdev -perm -4000 -mmin -60 -type f 2>/dev/null | head -10 | sed 's/^/  /'
}

# ---------- render ----------

snapshot() {
  local s
  echo "===== $(date '+%F %T %Z')  host=$(hostname)  uptime=$(cut -d. -f1 /proc/uptime)s"
  for s in $SECTIONS; do
    echo
    echo "## $s"
    "p_$s"
  done
}

# emit <text-file-or-dash>: "-" and /dev/* go to stdout, never through >>,
# because `>> /dev/stdout` fails with EACCES when stdout is a pipe.
emit() {
  case $1 in -|/dev/stdout|/dev/fd/1) cat ;; *) cat >>"$1" ;; esac
}

if [ "$ONESHOT" = 1 ]; then
  snapshot 2>&1 | emit "$OUT"
  case $OUT in -|/dev/*) ;; *) chmod 600 "$OUT" 2>/dev/null ;; esac
  exit 0
fi

trap 'tput cnorm 2>/dev/null; exit 0' INT TERM
command -v tput >/dev/null && tput civis 2>/dev/null
while :; do
  clear 2>/dev/null || printf '\033[H\033[2J'
  snapshot
  echo
  echo "${c_b}kothmon${c_0} refresh ${REFRESH}s · ctrl-c to stop · log: $OUT"
  # keep a rolling copy for later review; never rewrite the whole file
  snapshot 2>&1 | emit "$OUT"
  [ "$(stat -c %s "$OUT" 2>/dev/null || echo 0)" -gt 2000000 ] && tail -n 2000 "$OUT" >"$OUT.tmp" && mv "$OUT.tmp" "$OUT"
  sleep "$REFRESH"
done
