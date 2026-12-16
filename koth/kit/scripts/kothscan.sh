#!/bin/bash
# kothscan.sh — one-shot vuln sweep of OUR target box, adapted from
# tottfiy/course-work (FastAPI scanner) into a CLI that fits a 1-hour stage.
#
#   ./kothscan.sh -b web                  # ціль береться з teamenv.sh (правило 3.2)
#   ./kothscan.sh -H 10.0.<G>0.10 -b web  # або явно
#   ./kothscan.sh -b host -U root         # локальні перевірки через ssh
#   ./kothscan.sh -l                      # що встановлено на цій Kali
#   ./kothscan.sh -b web -n               # dry run: тільки друк команд
#
# Після прогону: ./summarize.sh ./runs/latest
#
# Bundles (pick one):
#   web    whatweb, nikto, nuclei(cve/exposure/misconfig/default-login), dalfox,
#          testssl, nmap http scripts, gobuster-style dir check via ffuf if present
#   host   nmap -sV -sC, then LOCAL checks on the target through ssh:
#          linpeas, LinEnum, lynis --pentest, rkhunter, chkrootkit, SUID/cap scan
#   code   semgrep, bandit, trivy fs, trufflehog against an app tree (path needed)
#   all    web + host (host part only when -U is given)
#
# Нічого не копіюється на ціль: усі локальні перевірки їдуть одним ssh-пайпом
# (`bash -s`), linpeas ллється по stdin. На цілі не лишається файлів.
#
# Rule guard: no DoS. nuclei runs with -exclude-tags dos, masscan is capped at
# --rate 2000, every tool has a timeout, and nothing here touches the platform
# or neighbouring subnets. Output goes to ./runs/<timestamp>/.
usage() {
  cat <<'USAGE'
kothscan.sh — один прогін сканерів по СВОЇЙ цілі
  -H HOST        ціль (або з VPN-конфігу через teamenv.sh)
  -u URL         базовий URL
  -b BUNDLE      web | host | code | all
  -U USER        ssh-користувач для host-бандла
  -k KEY -p PORT ssh-ключ і порт
  -d DIR         тека з кодом для бандла code
  -o DIR         куди писати (типово ./runs/<ts>)
  -n             dry-run: тільки друк команд
  -l             що встановлено на цій Kali
Нічого не копіюється на ціль: усе їде по ssh-пайпу.
USAGE
}

set -u

HOST=""
URL=""
BUNDLE=web
OUTDIR=""
SSH_USER=""
SSH_KEY=""
SSH_PORT=22
APP_DIR=""
DRY=0
LIST=0
ONLY=""
TIMEOUT_MUL=1

while getopts "H:u:b:o:U:k:p:d:lnh" opt; do
  case $opt in
    H) HOST=$OPTARG ;;
    u) URL=$OPTARG ;;
    b) BUNDLE=$OPTARG ;;
    o) OUTDIR=$OPTARG ;;
    U) SSH_USER=$OPTARG ;;
    k) SSH_KEY=$OPTARG ;;
    p) SSH_PORT=$OPTARG ;;
    d) APP_DIR=$OPTARG ;;
    l) LIST=1 ;;
    n) DRY=1 ;;
    h) usage; exit 0 ;;
    *) usage; exit 2 ;;
  esac
done

# підставити ціль із VPN-конфігу, якщо не задана явно (правило 3.2)
if [ -z "$HOST" ] && [ -z "$URL" ] && [ "$LIST" = 0 ]; then
  TE="$HOME/ctf/kothkit/teamenv.sh"; [ -x "$TE" ] || TE="$(dirname "$0")/teamenv.sh"
  if [ -x "$TE" ]; then
    HOST=$("$TE" --target-only 2>/dev/null) && echo "kothscan: ціль узято з VPN-конфігу: $HOST" >&2
  fi
fi

[ -n "$HOST" ] || [ -n "$URL" ] || [ "$LIST" = 1 ] || { usage; exit 2; }
[ -n "$URL" ] || URL="http://$HOST/"
URL=${URL%/}          # no trailing slash: every call site appends /path
HOST=${HOST:-${URL#*://}}; HOST=${HOST%%/*}; HOST=${HOST%%:*}

TS=$(date +%Y%m%d-%H%M%S)
OUTDIR=${OUTDIR:-./runs/$TS}
mkdir -p "$OUTDIR"
LOG="$OUTDIR/index.log"

have() { command -v "$1" >/dev/null 2>&1; }

say() { printf '%s\n' "$*" | tee -a "$LOG" >&2; }

run() { # run <name> <timeout> <cmd...>
  local name=$1 tmo=$2; shift 2
  local out="$OUTDIR/$name.txt"
  say "== $name: $*"
  if [ "$DRY" = 1 ]; then
    printf '  (dry) %s > %s\n' "$*" "$out" | tee -a "$LOG"
    return 0
  fi
  local t0; t0=$(date +%s)
  timeout "$((tmo * TIMEOUT_MUL))" "$@" >"$out" 2>&1
  local rc=$?
  local dt=$(( $(date +%s) - t0 ))
  say "   rc=$rc ${dt}s -> $out ($(wc -l <"$out" 2>/dev/null || echo 0) lines)"
  return $rc
}

ssh_run() { # ssh_run <name> <timeout> <remote command string>
  local name=$1 tmo=$2; shift 2
  local out="$OUTDIR/$name.txt"
  [ -n "$SSH_USER" ] || { say "-- $name skipped (no -U)"; return 0; }
  say "== $name (remote): $*"
  if [ "$DRY" = 1 ]; then
    printf '  (dry) ssh %s@%s %s > %s\n' "$SSH_USER" "$HOST" "$*" "$out" | tee -a "$LOG"
    return 0
  fi
  # -T: no pty. Without it ssh allocates a tty on the target, writes a utmp
  # record, and our scan session shows up in `w` / `who` / `last` for the
  # other two teams to read. A non-interactive command needs no tty.
  # ServerAliveInterval keeps a dead link from hanging the whole bundle.
  timeout "$((tmo * TIMEOUT_MUL))" ssh -T -p "$SSH_PORT" \
      ${SSH_KEY:+-i "$SSH_KEY"} -o BatchMode=yes -o StrictHostKeyChecking=accept-new \
      -o ServerAliveInterval=15 -o ServerAliveCountMax=2 \
      "$SSH_USER@$HOST" "$@" >"$out" 2>&1
  local rc=$?
  say "   rc=$rc -> $out"
  return $rc
}

# ---------------- inventory ----------------

if [ "$LIST" = 1 ]; then
  printf '%-14s %s\n' TOOL STATUS
  for t in nmap masscan nikto whatweb wpscan nuclei dalfox ffuf testssl.sh \
           linpeas LinEnum lynis rkhunter chkrootkit clamscan semgrep bandit trivy trufflehog tshark; do
    # linpeas/LinEnum live in a tools dir, not on PATH
    if have "$t"; then printf '%-14s %s\n' "$t" "$(command -v "$t")"
    else printf '%-14s %s\n' "$t" "-"; fi
  done
  echo
  echo "missing pieces: install.sh from tottfiy/course-work covers most;"
  echo "  go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
  echo "  go install github.com/projectdiscovery/ffuf@latest"
  exit 0
fi

say "target=$HOST url=$URL bundle=$BUNDLE out=$OUTDIR"
say "rules: our own box only (10.0.N0.10); no DoS (-exclude-tags dos), no platform scans"

# ---------------- web ----------------

web_bundle() {
  run nmap-web 600 nmap -Pn -sC -sV --script "http-title,http-headers,http-enum,http-shellshock" \
      -p 80,443,8080,8000,5000,3000,8443 "$HOST"
  if have whatweb; then run whatweb 300 whatweb -a 3 "$URL"; else say "-- whatweb absent"; fi
  # probes — 12 curl-запитів, ~2 с, і саме вони знаходять .env/.git/backup.
  # Тому ДО ffuf/nuclei: якщо часу обмаль, ці шляхи вже перевірені.
  run probes 120 bash -c '
    for p in /koth /flag /flags /king.txt /api /admin /.git/config /.env /backup.zip /phpinfo.php /server-status; do
      code=$(curl -s -o /dev/null -w "%{http_code}" --max-time 5 "'"$URL"'$p")
      [ "$code" != 404 ] && echo "$code $p"
    done'
  if have nikto; then run nikto 900 nikto -host "$URL" -maxtime 600s -nointeractive; else say "-- nikto absent"; fi
  if have dalfox; then run dalfox 600 dalfox url "$URL" --skip-bav --silence; else say "-- dalfox absent"; fi
  # testssl.sh needs its etc/ cipher maps; without them it only prints
  # "No cipher mapping file found". Check usability, not just presence.
  if have testssl.sh; then
    if testssl.sh --version 2>&1 | grep -qi 'No cipher mapping'; then
      say "-- testssl.sh встановлений, але без etc/ (cipher maps) — пропускаю"
    else
      run testssl 300 testssl.sh --quiet --severity HIGH "$HOST:443"
    fi
  else say "-- testssl absent"; fi
  if have ffuf; then
    if [ -r /usr/share/wordlists/dirb/common.txt ]; then
      # -timeout 5 і -maxtime: без них ffuf може висіти на повільному сервісі
      # хвилинами. На етапі 90 с достатньо, щоб знайти головні шляхи.
      run ffuf-dirs 90 ffuf -s -w /usr/share/wordlists/dirb/common.txt -u "$URL/FUZZ" \
          -mc 200,204,301,302,401,403 -t 40 -rate 60 -timeout 4 -maxtime 60
    else say "-- ffuf present, wordlist missing"; fi
  fi
  # quick manual probes that cost nothing and often win a stage
  # nuclei йде ОСТАННІМ: він найдовший і може зайняти весь бюджет часу.
  # Якщо він зависне, решта бандла вже зібрана.
  if have nuclei; then
    # First run of nuclei downloads templates and can hang for minutes. On a
    # stage that is fatal, so: use what is on disk, never auto-update, and say
    # so loudly when there are no templates at all.
    # nuclei puts templates in several places depending on how it was run:
    #   ~/nuclei-templates            (manual -update-templates as root)
    #   ~/.local/nuclei-templates     (default since v3)
    #   /root/nuclei-templates        (root)
    # Checking only the first one skipped a machine that HAD 14k templates.
    ntpl=""
    for d in "$HOME/.local/nuclei-templates" "$HOME/nuclei-templates" \
             /root/.local/nuclei-templates /root/nuclei-templates \
             /usr/share/nuclei-templates; do
      [ -d "$d" ] && { ntpl=$d; break; }
    done
    if [ -z "$ntpl" ]; then
      say "-- nuclei: шаблонів немає на диску, пропускаю (на етапі не качати!)"
      say "   підготуй заздалегідь: nuclei -update-templates"
    else
    say "   nuclei templates: $ntpl"
    # severity + tags chosen to avoid the dos template family entirely
    run nuclei 180 nuclei -u "$URL" -severity critical,high,medium \
        -duc -silent -stats -no-color \
        -tags cve,exposure,misconfig,default-login,tech -exclude-tags dos,fuzz \
        -timeout 8 -retries 1 -rate-limit 60 -jsonl
    fi
  else say "-- nuclei absent"; fi
}

# ---------------- host (through ssh) ----------------

host_bundle() {
  run nmap-host 600 nmap -Pn -sV -sC -p- --min-rate 1000 --max-retries 2 "$HOST"
  if [ -z "$SSH_USER" ]; then
    say "-- host bundle needs -U <user>; skipping local checks"
    return 0
  fi
  # Нічого не «стейджимо»: кожна перевірка їде по власному ssh-пайпу
  # (`bash -s`), тож на цілі не лишається ні скриптів, ні каталогів.
  # linpeas, якщо його треба, ллється в пам'ять через stdin (bash -s).
  # linpeas без файлу на диску цілі: локальний скрипт їде по stdin
  if [ "$DRY" = 0 ]; then
    for f in /usr/share/linpeas/linpeas.sh ./linpeas.sh; do
      [ -r "$f" ] || continue
      say "== linpeas через stdin (без файлу на цілі)"
      timeout 1200 ssh -T -p "$SSH_PORT" ${SSH_KEY:+-i "$SSH_KEY"} \
        -o BatchMode=yes "$SSH_USER@$HOST" 'bash -s -- -a' \
        <"$f" >"$OUTDIR/linpeas.txt" 2>&1
      break
    done
  fi
  ssh_run enum-core 300 'id; uname -a; cat /etc/os-release | head -3; sudo -n -l 2>&1; getcap -r / 2>/dev/null | head -40'
  ssh_run suid 300 'find / -xdev -perm -4000 -type f 2>/dev/null'
  ssh_run cron-writable 300 'ls -la /etc/cron.* /var/spool/cron 2>/dev/null; find /etc/cron* -writable 2>/dev/null'
  ssh_run services 200 'ss -tlnp 2>/dev/null; systemctl list-units --type=service --state=running --no-pager 2>/dev/null | head -30'
  ssh_run clamav-webshells 600 'command -v clamscan >/dev/null 2>&1 && clamscan -r -i --include="\\.(php|phtml|jsp|aspx?)$" /var/www /opt /srv 2>/dev/null | tail -30 || echo "clamscan absent"'
  ssh_run creds-hunt 600 'grep -rIl --include=*.php --include=*.env --include=*.yml --include=*.conf -E "password|passwd|DB_PASS" /var/www /opt /srv 2>/dev/null | head -20'
  # LinEnum is quieter than linpeas and survives when linpeas' colour codes
  # annoy a parser; run both when present.
  # LinEnum їде по stdin так само, як linpeas: на цілі нічого не лишається.
  for f in /usr/share/linenum/LinEnum.sh ./LinEnum.sh; do
    [ -r "$f" ] || continue
    say "== LinEnum через stdin (без файлу на цілі)"
    timeout 900 ssh -T -p "$SSH_PORT" ${SSH_KEY:+-i "$SSH_KEY"} \
      -o BatchMode=yes "$SSH_USER@$HOST" 'bash -s' \
      <"$f" >"$OUTDIR/linenum.txt" 2>&1
    break
  done
  if have lynis; then ssh_run lynis 1800 'lynis audit system --pentest --quiet 2>/dev/null | tail -80'; fi
  ssh_run rootkit 600 'rkhunter --check --sk 2>/dev/null | tail -40; chkrootkit 2>/dev/null | grep -i infected'
}

# ---------------- code ----------------

code_bundle() {
  local d=${APP_DIR:-.}
  if have semgrep; then run semgrep 1200 semgrep --config auto --json --quiet "$d"; else say "-- semgrep absent"; fi
  if have bandit; then run bandit 600 bandit -r "$d" -f json -q; else say "-- bandit absent"; fi
  if have trivy; then run trivy 1200 trivy fs "$d" --format json --quiet; else say "-- trivy absent"; fi
  if have trufflehog; then run trufflehog 900 trufflehog filesystem "$d" --no-update --json; else say "-- trufflehog absent"; fi
}

case $BUNDLE in
  web)  web_bundle ;;
  host) host_bundle ;;
  code) code_bundle ;;
  all)  web_bundle; host_bundle ;;
  *) echo "kothscan: unknown bundle $BUNDLE (web|host|code|all)" >&2; exit 2 ;;
esac

say "done. index: $LOG"
say "parsed view: ./runs/latest -> summarize.sh $OUTDIR"
exit 0
