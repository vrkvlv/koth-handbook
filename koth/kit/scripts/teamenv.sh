#!/bin/bash
# teamenv.sh — derive our VPN identity and our target from the VPN config.
#
#   ./teamenv.sh                          # автовизначення (wg або tun), друк
#   ./teamenv.sh --wg ~/ctf/bestctf26.conf
#   ./teamenv.sh --ovpn ~/ctf/mohyla.ovpn
#   ./teamenv.sh --write ~/ctf/team.env    # зберегти, щоб інші скрипти сорсили
#   ./teamenv.sh --target 10.0.50.10       # якщо правило 3.2 не застосовне
#
# Правило 3.2 (Survival Guide): наша підмережа 10.8.<G>.x → наша ціль 10.0.<G>0.10.
# Тобто 10.8.5.7 → ціль 10.0.50.10. Скрипт виводить це з фактичної адреси
# інтерфейсу, а не з припущення, бо OpenVPN видає адресу динамічно.
#
# Нічого не змінює на цілі й не робить запитів у мережу.
# Запускається ТІЛЬКИ на своїй Kali: читає наш VPN-інтерфейс.
usage() {
  cat <<'USAGE'
teamenv.sh — своя VPN-адреса і ціль (10.8.<G>.x -> 10.0.<G>0.10)
  --wg FILE      WireGuard-конфіг
  --ovpn FILE    OpenVPN-конфіг
  --write FILE   зберегти для інших скриптів
  --target IP    задати ціль вручну
  --ip-only      лише своя адреса
  --target-only  лише ціль
Запускати ТІЛЬКИ на своїй Kali.
USAGE
}

set -u

WG=""
OVPN=""
WRITE=""
TARGET_OVERRIDE=""
QUIET=0
TARGET_ONLY=0
IP_ONLY=0

while [ $# -gt 0 ]; do
  case $1 in
    --wg) WG=$2; shift 2 ;;
    --ovpn) OVPN=$2; shift 2 ;;
    --write) WRITE=$2; shift 2 ;;
    --target) TARGET_OVERRIDE=$2; shift 2 ;;
    -q|--quiet) QUIET=1; shift ;;
    --target-only) QUIET=1; TARGET_ONLY=1; shift ;;
    --ip-only) QUIET=1; IP_ONLY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "teamenv: unknown arg $1" >&2; exit 2 ;;
  esac
done

say() { [ "$QUIET" = 1 ] || printf '%s\n' "$*"; }

# ---------- 1. знайти конфіг, якщо не задано ----------
if [ -z "$WG" ] && [ -z "$OVPN" ]; then
  for c in "$HOME"/ctf/*.conf "$HOME"/*.conf "$HOME"/ctf/*.ovpn "$HOME"/*.ovpn \
           /root/.kc/*.conf /etc/wireguard/*.conf; do
    [ -f "$c" ] || continue
    case $c in
      *.ovpn) [ -z "$OVPN" ] && OVPN=$c ;;
      *.conf) grep -q '^\[Interface\]' "$c" 2>/dev/null && [ -z "$WG" ] && WG=$c ;;
    esac
  done
fi

OUR_IP=""
IFACE=""
SRC=""
ALL_IFACES=""

# ---------- 2. адреса з інтерфейсу (найнадійніше) ----------
# Інтерфейс визначаємо за назвою: wg* для WireGuard, tun*/tap* для OpenVPN.
find_iface_ip() {
  local pattern=$1 ip i
  for i in $(ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | cut -d@ -f1); do
    # pattern "any" = не фільтрувати за іменем: WireGuard-інтерфейс називається
    # як конфіг (bestctf26), а не wg0, тому ім'я нічого не гарантує.
    [ "$pattern" = any ] || case $i in $pattern) ;; *) continue ;; esac
    ip=$(ip -4 -o addr show dev "$i" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -1)
    [ -n "$ip" ] || continue
    # Only accept an address that fits the CTF scheme 10.8.<G>.x. On a machine
    # with several tunnels (HTB tun0, a second tun9, our wireguard) the first
    # tun* is usually the WRONG one, and the wrong IP gives the wrong target.
    case $ip in
      10.8.*) ;;
      *) ALL_IFACES="${ALL_IFACES}${i}=${ip} " ; continue ;;
    esac
    IFACE=$i; OUR_IP=$ip; return 0
  done
  return 1
}

# ---------- 3. WireGuard: адреса є в конфізі ----------
if [ -n "$WG" ] && [ -f "$WG" ]; then
  conf_ip=$(sed -n 's/^[[:space:]]*Address[[:space:]]*=[[:space:]]*\([0-9.]*\).*/\1/p' "$WG" | head -1)
  # живий інтерфейс має приоритет: конфіг міг бути інший
  find_iface_ip any && SRC="live:$IFACE" || {
    [ -n "$conf_ip" ] && { OUR_IP=$conf_ip; SRC="conf:$WG"; }
  }
fi

# ---------- 4. OpenVPN: адреса тільки після підключення ----------
if [ -z "$OUR_IP" ] && [ -n "$OVPN" ] && [ -f "$OVPN" ]; then
  find_iface_ip any && SRC="live:$IFACE"
  # якщо сервер видає статично через ifconfig-push, він може бути в конфізі
  if [ -z "$OUR_IP" ]; then
    v=$(grep -oE '^ifconfig[[:space:]]+[0-9.]+' "$OVPN" 2>/dev/null | awk '{print $2}' | head -1)
    [ -n "$v" ] && { OUR_IP=$v; SRC="conf:$OVPN"; }
  fi
fi

# ---------- 5. остання спроба: будь-який tun/wg ----------
[ -z "$OUR_IP" ] && { find_iface_ip any && SRC="live:$IFACE"; }

if [ -z "$OUR_IP" ]; then
  echo "teamenv: не знайшов VPN-адресу." >&2
  echo "  Перевір, що тунель піднято: sudo wg show | ip -4 addr | grep -E 'wg|tun'" >&2
  echo "  Або вкажи вручну: --target 10.0.50.10" >&2
  exit 1
fi

# ---------- 6. вивести ціль за правилом 3.2 ----------
# 10.8.<G>.x -> 10.0.<G>0.10
G=""
TARGET=""
case $OUR_IP in
  10.8.*)
    G=$(printf '%s' "$OUR_IP" | cut -d. -f3)
    TARGET="10.0.$((G * 10)).10"
    ;;
  172.30.88.*|10.10.*|192.168.*)
    # інша схема: правило 3.2 тут не діє, потрібен явний --target
    G=""
    TARGET=""
    ;;
  *)
    G=$(printf '%s' "$OUR_IP" | cut -d. -f3)
    TARGET="10.0.$((G * 10)).10"
    ;;
esac

[ -n "$TARGET_OVERRIDE" ] && { TARGET=$TARGET_OVERRIDE; SRC="$SRC (target overridden)"; }

# Якщо на машині кілька тунелів — сказати явно, які проігноровано.
if [ -n "${ALL_IFACES:-}" ]; then
  say "skipped  = $ALL_IFACES(не 10.8.x — чужі VPN)"
fi

say "our_ip   = $OUR_IP"
say "iface    = ${IFACE:-?}"
say "source   = $SRC"
say "group    = ${G:-?}   (правило 3.2: 10.8.<G>.x -> 10.0.<G>0.10)"
if [ -n "$TARGET" ]; then
  say "target   = $TARGET"
else
  say "target   = ?   (схема не 10.8.x — вкажи --target явно)"
fi

# ---------- 7. зберегти для інших скриптів ----------
if [ -n "$WRITE" ]; then
  umask 077
  {
    echo "# generated by teamenv.sh $(date -Is) — не комітити"
    echo "OUR_IP='$OUR_IP'"
    echo "IFACE='${IFACE:-}'"
    echo "GROUP='${G:-}'"
    echo "TARGET='${TARGET:-}'"
    echo "TEAM='${TEAM:-mohyla}'"
  } >"$WRITE"
  say "written  = $WRITE"
fi

# ---------------------------------------------------------------------------
# Preflight: чи справді ціль іде через НАШ тунель? На машині можуть бути інші
# VPN (HTB тощо) з маршрутами на 10.10.x і подібні — мовчазна помилка тут
# означає стріляти в чужу мережу.
# ---------------------------------------------------------------------------
if [ -n "$TARGET" ] && command -v ip >/dev/null 2>&1; then
  route=$(ip route get "$TARGET" 2>/dev/null | head -1)
  dev=$(printf '%s' "$route" | awk '{for(i=1;i<NF;i++) if ($i=="dev") print $(i+1)}')
  src=$(printf '%s' "$route" | awk '{for(i=1;i<NF;i++) if ($i=="src") print $(i+1)}')
  if [ -n "$dev" ] && [ -n "$IFACE" ] && [ "$dev" != "$IFACE" ]; then
    echo "teamenv: УВАГА — $TARGET іде через $dev (src $src), а наш тунель $IFACE." >&2
    echo "         Це може бути інший VPN. Перевір маршрути: ip route get $TARGET" >&2
    say "route    = via $dev src $src  (НЕ через $IFACE!)"
  elif [ -n "$dev" ]; then
    say "route    = via $dev src ${src:-?}  ok"
  fi
fi

# машинний режим: $(teamenv.sh --target-only) у підстановці команд
[ "$IP_ONLY" = 1 ] && { printf '%s\n' "$OUR_IP"; exit 0; }
[ "$TARGET_ONLY" = 1 ] && { [ -n "$TARGET" ] && printf '%s\n' "$TARGET" || exit 1; }
exit 0
