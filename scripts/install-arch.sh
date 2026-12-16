#!/usr/bin/env bash
# install-arch.sh — поставити інструменти для connect/shell-помічника на Arch Linux.
# (Середовище — Arch, не Kali. Запускай із себе.)
#
#   bash scripts/install-arch.sh            # поставити все, чого бракує
#   bash scripts/install-arch.sh --check    # лише показати, що є / чого нема
#
# Що ставить:
#   sshpass     — pacman (потрібен sudo-пароль у твоєму терміналі)
#   netexec/nxc — у власний venv (python3.11, бо NetExec ще не тримає 3.14), з GitHub; симлінк у
#                 ~/.local/bin (без sudo). NetExec НЕ на PyPI — ставиться з git.
#   evil-winrm  — gem --user-install (без sudo)
# Уже є на цій машині: nmap, xfreerdp3, ssh.  ~/.local/bin має бути в PATH (у тебе вже є в ~/.zshrc).
set -u

LBIN="$HOME/.local/bin"
VENV="$HOME/.local/share/jeopardy-venv"
have() { command -v "$1" >/dev/null 2>&1; }
nxc_bin() { command -v netexec || command -v nxc || true; }

if [ "${1:-}" = "--check" ]; then
  printf '%-12s %s\n' sshpass    "$(command -v sshpass    || echo '-')"
  printf '%-12s %s\n' netexec    "$(nxc_bin               || echo '-')"
  printf '%-12s %s\n' evil-winrm "$(command -v evil-winrm || echo '-')"
  printf '%-12s %s\n' nmap       "$(command -v nmap       || echo '-')"
  printf '%-12s %s\n' xfreerdp3  "$(command -v xfreerdp3  || echo '-')"
  printf '%-12s %s\n' ssh        "$(command -v ssh        || echo '-')"
  echo "PATH має містити $LBIN : $(case ":$PATH:" in *":$LBIN:"*) echo yes;; *) echo 'НІ — додай у ~/.zshrc';; esac)"
  exit 0
fi

mkdir -p "$LBIN"

echo "== sshpass (pacman, спитає sudo-пароль) =="
if have sshpass; then echo "   вже є"; else
  sudo pacman -S --needed --noconfirm sshpass || echo "   ⚠ не вдалося (постав вручну: sudo pacman -S sshpass)"
fi

echo "== netexec (venv python3.11, з GitHub, без sudo) =="
if nxc_bin >/dev/null; then echo "   вже є: $(nxc_bin)"; else
  PY=python3.11; have "$PY" || PY=python3   # 3.14 поки не підтримується NetExec
  "$PY" -m venv "$VENV" \
    && "$VENV/bin/pip" install --quiet --upgrade pip \
    && "$VENV/bin/pip" install --quiet "git+https://github.com/Pennyw0rth/NetExec.git" \
    && ln -sf "$VENV/bin/netexec" "$LBIN/netexec" \
    && ln -sf "$VENV/bin/nxc" "$LBIN/nxc" 2>/dev/null
  if [ -x "$VENV/bin/nxc" ]; then echo "   ok"; else echo "   ⚠ не вдалося (постав: yay -S netexec, або venv на python3.11)"; fi
fi

echo "== evil-winrm (gem --user-install, без sudo) =="
if have evil-winrm; then echo "   вже є"; else
  gem install --user-install evil-winrm >/dev/null 2>&1
  gembin="$(ruby -e 'puts Gem.user_dir' 2>/dev/null)/bin"
  [ -x "$gembin/evil-winrm" ] && ln -sf "$gembin/evil-winrm" "$LBIN/evil-winrm"
  have evil-winrm || [ -x "$LBIN/evil-winrm" ] && echo "   ok (через $LBIN)" || echo "   ⚠ не вдалося (постав: gem install evil-winrm)"
fi

echo
echo "Готово. Перевір: bash scripts/install-arch.sh --check"
case ":$PATH:" in *":$LBIN:"*) ;; *)
  echo "⚠ Додай у ~/.zshrc:  export PATH=\"\$HOME/.local/bin:\$PATH\"  (і перезапусти термінал)";;
esac
