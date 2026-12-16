#!/bin/bash
usage() {
  cat <<'USAGE'
kick.sh — одноразово скинути з гори ІНШОГО ROOT-учасника
  list                 хто на машині: свій / друг / нерут / root
  pts N                скинути сесію pts/N
  pid N                скинути PID
  --dry                показати, що буде зроблено
  --force              обійти friends/protect (whitelist), але НЕ правило root-vs-root
  --i-am-root          підтвердити, що ми root і змагаємось (без нього — відмова)

ПРАВИЛА (від організаторів):
  * root може скинути лише ІНШОГО ROOT. Нерут-учасника вбивати НЕ МОЖНА.
  * Ніяких скриптів, що автоматично видаляють усіх root'ів крім нас.
    Ніяких циклів, cron, systemd. Один виклик = один кік.
  * Після кіку — закрити дірку, якою він став root (PATCH.md).
USAGE
}

set -u

KC=${KC:-/root/.kc}
PROTECT="$KC/protect"
DRY=0
FORCE=0
CONFIRMED=0
CMD=""
SUB=""

while [ $# -gt 0 ]; do
  case $1 in
    --dry) DRY=1; shift ;;
    --force) FORCE=1; shift ;;
    --i-am-root) CONFIRMED=1; shift ;;
    -h|--help) usage; exit 0 ;;
    list|pts|pid) CMD=$1; shift ;;
    *) SUB=$1; shift ;;
  esac
done
CMD=${CMD:-list}

# root перевіряємо ПЕРШИМ: неруту треба почути саме це
if [ "$(id -u)" != 0 ]; then
  echo "kick: потрібен root (правило: root проти root)" >&2
  exit 1
fi

# ---------------------------------------------------------------------------
# Guard rail 1: НІКОЛИ з cron/systemd/без терміналу.
# Організатори прямо заборонили скрипти, що автоматично видаляють root'ів.
# ---------------------------------------------------------------------------
if [ "$CMD" != list ] && [ -z "${KICK_REMOTE_OK:-}" ] && \
   { [ -n "${INVOCATION_ID:-}" ] || { [ ! -t 1 ] && [ -z "${SSH_TTY:-}" ] && \
     { [ -z "${TERM:-}" ] || [ "${TERM:-}" = dumb ]; }; }; }; then
  echo "kick: відмовляюсь працювати з cron/systemd/без терміналу." >&2
  echo "      Автоматичне видалення root'ів — заборонено. Один кік = один виклик." >&2
  exit 3
fi

red()  { printf '\033[31m%s\033[0m\n' "$*"; }
green(){ printf '\033[32m%s\033[0m\n' "$*"; }
dim()  { printf '\033[2m%s\033[0m\n' "$*"; }

is_friend_ip() {
  local ip=$1
  # порожній IP — НЕ друг (інакше суперник проходить повз whitelist)
  case $ip in 127.0.0.1|::1) return 0 ;; "") return 1 ;; esac
  local f
  for f in ${KICK_FRIENDS:-}; do
    [ "$f" = "$ip" ] && return 0
  done
  return 1
}

is_protected_pid() {
  local pid=$1
  [ -r "$PROTECT" ] || return 1
  grep -qxF -- "$pid" "$PROTECT" 2>/dev/null
}

session_ip() {
  local tty=$1
  [ -n "$tty" ] && [ "$tty" != "-" ] || return 0
  who -u 2>/dev/null | awk -v t="$tty" '$3==t {print $NF}' | tr -d '()' | head -1
}

pid_of_tty() {
  local tty=$1
  who -u 2>/dev/null | awk -v t="$tty" '$3==t && $(NF-1) ~ /^[0-9]+$/ {print $(NF-1); exit}'
}

ip_of_pid() {
  local pid=$1
  [ -n "$pid" ] && [ "$pid" != "-" ] || return 0
  ss -tnp 2>/dev/null | grep -F "pid=$pid," | awk '{print $5}' | sed 's/:[0-9]*$//' | head -1
}

# ---------------------------------------------------------------------------
# list: хто на машині, і хто з них root
# ---------------------------------------------------------------------------
if [ "$CMD" = list ]; then
  echo "=== сесії (root / нерут / друг) ==="
  printf '%-10s %-10s %-16s %-8s %s\n' USER TTY FROM PID VERDICT
  who -a 2>/dev/null | grep -vE 'system boot|run-level|LOGIN' | while read -r line; do
    u=$(printf '%s' "$line" | awk '{print $1}')
    case $u in sshd|gdm|lightdm|sddm|"") continue ;; esac
    t=$(printf '%s' "$line" | grep -oE '(pts/[0-9]+|tty[0-9]+|seat[0-9]+|console)' | head -1)
    case ${t:-} in seat*|tty[0-9]*|console) continue ;; esac
    from=$(printf '%s' "$line" | grep -oE '\([^)]*\)$' | tr -d '()')
    [ -z "$from" ] && from=$([ -n "${t:-}" ] && session_ip "$t")
    pid=$(printf '%s' "$line" | awk '{for(i=NF;i>0;i--) if ($i ~ /^[0-9]+$/ && $(i+1) ~ /^\(/) {print $i; exit}}')

    # чи це root-сесія: дивимось власника процесу сесії
    is_root=no
    [ -n "${pid:-}" ] && [ "$(ps -o user= -p "$pid" 2>/dev/null | tr -d ' ')" = root ] && is_root=yes

    if is_friend_ip "$from"; then verdict=$(green "друг — не чіпати")
    elif [ "$u" = "$(id -un)" ]; then verdict=$(green "свій")
    elif [ "$is_root" = yes ]; then verdict=$(red "ROOT-суперник — можна скинути")
    else verdict=$(dim "нерут — вбивати НЕ МОЖНА")
    fi
    printf '%-10s %-10s %-16s %-8s %s\n' "$u" "${t:-(notty)}" "${from:--}" "${pid:--}" "$verdict"
  done
  dim ""
  dim "  friends: ${KICK_FRIENDS:-<порожньо>}  (тільки в пам'яті, не на диску)"
  dim "  скинути: kick.sh --i-am-root pts N"
  exit 0
fi

[ -n "$SUB" ] || { echo "kick: вкажи pts/N або PID" >&2; exit 2; }

# ---------------------------------------------------------------------------
# Guard rail 2: ми мусимо бути root і підтвердити намір
# ---------------------------------------------------------------------------
if [ "$CONFIRMED" != 1 ] && [ "$DRY" != 1 ]; then
  echo "kick: підтверди намір прапорцем --i-am-root." >&2
  echo "      Це одноразовий кік root-суперника, не автоматизація." >&2
  exit 2
fi

# ---------------------------------------------------------------------------
# знайти ціль
# ---------------------------------------------------------------------------
if [ "$CMD" = pts ]; then
  case $SUB in pts/*) tty=$SUB ;; *) tty="pts/$SUB" ;; esac
  pid=$(pid_of_tty "$tty")
  if [ -z "$pid" ]; then
    echo "kick: $tty немає в utmp — це notty-сесія (ssh -T)." >&2
    echo "      PID шукай у логах: journalctl -u ssh | grep 'session opened'" >&2
    echo "      або: kick.sh list" >&2
    exit 1
  fi
else
  pid=$SUB
  [ -n "$pid" ] && [ "$pid" != 0 ] || { echo "kick: некоректний PID '$SUB'" >&2; exit 2; }
  ps -p "$pid" >/dev/null 2>&1 || { echo "kick: pid $pid не існує" >&2; exit 1; }
  tty=$(ps -o tty= -p "$pid" 2>/dev/null | tr -d ' ')
fi

from=$(session_ip "${tty:-}")
[ -z "$from" ] && from=$(ip_of_pid "$pid")
tuser=$(ps -o user= -p "$pid" 2>/dev/null | tr -d ' ')

echo "ціль: pid=$pid tty=${tty:--} user=$tuser from=${from:--}"

# ---------------------------------------------------------------------------
# Guard rail 3: whitelist (свої) — обходиться лише --force
# ---------------------------------------------------------------------------
verdict=""
is_protected_pid "$pid" && verdict="protected (у $PROTECT)"
[ -z "$verdict" ] && [ "$tuser" = "$(id -un)" ] && verdict="свій uid"
[ -z "$verdict" ] && is_friend_ip "$from" && verdict="друг ($from)"

if [ -n "$verdict" ] && [ "$FORCE" != 1 ]; then
  green "НЕ чіпаю: $verdict — pid $pid"
  dim "  --force, якщо точно не свій"
  exit 0
fi
[ "$FORCE" = 1 ] && [ -n "$verdict" ] && red "FORCE: ігнорую whitelist ($verdict)"

# ---------------------------------------------------------------------------
# Guard rail 4: ГОЛОВНЕ ПРАВИЛО — лише root проти root.
# Нерут-учасника вбивати не можна.
# ---------------------------------------------------------------------------
if [ "$tuser" != root ]; then
  red "ВІДМОВА: сесія належить '$tuser', а не root."
  echo "  Правило: якщо ти root і вбиваєш шел нерут-учасника — не можна." >&2
  echo "  Дозволено лише root проти root, коли обидва змагаються за вершину." >&2
  exit 4
fi

if [ "$DRY" = 1 ]; then
  dim "dry-run: kill -HUP $pid (нічого не зроблено)"
  exit 0
fi

# ---------------------------------------------------------------------------
# одноразовий кік: SIGHUP (штатне закриття сесії), потім SIGKILL якщо треба
# ---------------------------------------------------------------------------
kill -HUP "$pid" 2>/dev/null
sleep 0.5
if kill -0 "$pid" 2>/dev/null; then
  kill -KILL "$pid" 2>/dev/null
fi
green "сесію $tuser (pid $pid) скинуто."
echo
echo "ДАЛІ ОБОВ'ЯЗКОВО: закрити дірку, якою він став root." >&2
echo "  - прибрати його ключ:  sed -i '/<його-коментар>/d' /root/.ssh/authorized_keys" >&2
echo "  - змінити пароль root: passwd root" >&2
echo "  - прибрати його cron:  crontab -l | grep -v '<маркер>' | crontab -" >&2
echo "  - патч дірки:          docs/PATCH.md" >&2
echo "  Інакше він повернеться за хвилину, і кік нічого не дав." >&2
