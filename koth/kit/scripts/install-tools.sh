#!/bin/bash
# install-tools.sh — top up the Kali VM with the scanners kothscan.sh expects.
#
#   sudo ./install-tools.sh            # everything that is missing
#   ./install-tools.sh --list          # what is missing
#   ./install-tools.sh --no-docker     # skip trivy via docker
#
# Already present on this VM (checked 2026-11-13): nmap, masscan, nikto, nuclei,
# ffuf, whatweb, gobuster, wpscan, docker, pip3, go. Missing: testssl.sh, dalfox,
# semgrep, bandit, trivy, trufflehog, lynis, rkhunter, chkrootkit, linpeas.
usage() {
  cat <<'USAGE'
install-tools.sh — добрати сканери на Kali
  --list        що бракує
  --no-docker   без docker для trivy
Потрібен sudo.
USAGE
}

set -u
LIST=0
DOCKER=1
for a in "$@"; do
  case $a in
    --list) LIST=1 ;;
    --no-docker) DOCKER=0 ;;
    -h|--help) usage; exit 0 ;;
  esac
done

have() { command -v "$1" >/dev/null 2>&1; }
WANT="testssl.sh dalfox semgrep bandit trivy trufflehog lynis rkhunter chkrootkit chkrootkit"
MISS=""
for t in $WANT; do have "$t" || MISS="$MISS $t"; done
[ -r /usr/share/linpeas/linpeas.sh ] || [ -r "$HOME/ctf/kothkit/linpeas.sh" ] || MISS="$MISS linpeas"

if [ "$LIST" = 1 ]; then
  echo "missing:$MISS"
  echo "go:     $(command -v go || echo -)"
  echo "pip3:   $(command -v pip3 || echo -)"
  echo "docker: $(command -v docker || echo -)"
  exit 0
fi

[ "$(id -u)" = 0 ] && SUDO="" || SUDO="sudo -n"
$SUDO apt-get update -qq 2>&1 | tail -2

echo "== apt: lynis rkhunter chkrootkit testssl.sh"
$SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
  lynis rkhunter chkrootkit testssl.sh 2>&1 | tail -5

echo "== pip: semgrep bandit trufflehog"
python3 -m pip install --quiet --break-system-packages semgrep bandit 2>&1 | tail -3

if have go; then
  echo "== go: dalfox"
  # shellcheck disable=SC2016
  $SUDO -E env "PATH=$PATH:$(go env GOPATH)/bin" bash -c \
    'GOBIN=/usr/local/bin go install github.com/hahwul/dalfox/v2@latest' 2>&1 | tail -3
else
  echo "== go missing, skipping dalfox and trufflehog binaries"
fi

echo "== LinEnum (немає в apt Kali — тягнемо з upstream)"
$SUDO mkdir -p /usr/share/linenum
$SUDO curl -sL -o /usr/share/linenum/LinEnum.sh \
  https://raw.githubusercontent.com/rebootuser/LinEnum/master/LinEnum.sh 2>/dev/null
$SUDO chmod 755 /usr/share/linenum/LinEnum.sh
[ -s /usr/share/linenum/LinEnum.sh ] && echo "   ok: $(wc -c </usr/share/linenum/LinEnum.sh) bytes" \
  || echo "   FAIL: не завантажився"

echo "== linpeas"
$SUDO mkdir -p /usr/share/linpeas
$SUDO curl -sL -o /usr/share/linpeas/linpeas.sh \
  https://github.com/peass-ng/PEASS-ng/releases/latest/download/linpeas.sh
$SUDO chmod 755 /usr/share/linpeas/linpeas.sh

echo "== trivy"
if [ "$DOCKER" = 1 ] && have docker; then
  # docker avoids another apt repo; kothscan.sh calls the binary, so wrap it
  $SUDO tee /usr/local/bin/trivy >/dev/null <<'EOF'
#!/bin/sh
exec docker run --rm -v "$PWD:/src" -w /src aquasec/trivy:latest "$@"
EOF
  $SUDO chmod 755 /usr/local/bin/trivy
else
  $SUDO apt-get install -y -qq trivy 2>&1 | tail -3
fi

echo "== nuclei templates"
# без шаблонів kothscan пропускає nuclei; на етапі качати їх нема коли
if command -v nuclei >/dev/null 2>&1; then
  if ls "$HOME/.local/nuclei-templates" "$HOME/nuclei-templates" >/dev/null 2>&1; then
    echo "   шаблони вже є: $(find "$HOME/.local/nuclei-templates" "$HOME/nuclei-templates" -name '*.yaml' 2>/dev/null | wc -l) файлів"
  else
    echo "   качаю шаблони (один раз, ~90 MB)..."
    nuclei -update-templates -silent 2>&1 | tail -2
  fi
fi

echo "== verify"
for t in testssl.sh dalfox semgrep bandit trivy trufflehog lynis rkhunter chkrootkit; do
  printf '%-12s %s\n' "$t" "$(command -v "$t" || echo '-')"
done
printf '%-12s %s\n' linpeas "$(ls /usr/share/linpeas/linpeas.sh 2>/dev/null || echo -)"
