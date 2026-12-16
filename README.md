# jeopardy-handbook

Особистий довідник + лаунчер для CTF (Jeopardy). Усе офлайн-орієнтоване, без ШІ: на змаганні
ШІ-чати/ШІ-режими заборонені, решта інструментів і сайтів — дозволені як заздалегідь підготовлені
матеріали.

Репо складається з **двох шарів**:
1. **Довідник** — читаєш і копіюєш команди (`jeopardy/`, `INDEX.md`, `CHEATSHEET.md`).
2. **Лаунчер** — `scripts/ctf` сам обирає потрібний солвер за типом файлу й показує точну команду.

Самі солвери (`solve.py`, `stego.py`, `cipher.py`, …) живуть в окремому наборі **KyivCapitals** —
репо їх **не копіює, а викликає** (SSOT). Шлях до набору — у [`scripts/ctf.conf`](scripts/ctf.conf).

## Швидкий старт

```bash
# 1. вказати, де лежить набір солверів (один раз):
#    відредагуй scripts/ctf.conf → KIT="$HOME/ctf/kyivcapitals-kit/prep"
./scripts/ctf where          # перевірити, що набір знайдено

# 2. зручно мати ctf у PATH:
export PATH="$PWD/scripts:$PATH"

# 3. працювати:
ctf challenge.png            # авто: stego.py (+ показує команду)
ctf cipher 'Uryyb Jbeyq'     # cipher.py
ctf rdp                      # пошук по довіднику
ctf web                      # веб-інтерфейс (connect / solvers / cheatsheets)
```

## Веб-інтерфейс

```bash
ctf web                      # 127.0.0.1:8777, друкує URL із токеном
ctf web --port 9000
ctf web --bind 0.0.0.0       # поділитися з командою по VPN (свідомо!)
```
Три вкладки: **Connect** (вводиш IP/user/pass → скан портів + перевірка WinRM/SSH/RDP → вердикт,
готова команда, кнопка «відкрити шел у терміналі»), **Solvers** (drop файл → `scripts/ctf`),
**Cheatsheets** (довідники репо). Слухає лише `127.0.0.1` + токен; нічого не виходить за межі машини.

Інструменти для Connect ставляться під Arch:
```bash
bash scripts/install-arch.sh --check   # що є / чого нема
bash scripts/install-arch.sh           # netexec+evil-winrm (без sudo), sshpass (pacman)
```

## Навігація

| Файл | Що це |
|---|---|
| [`INDEX.md`](INDEX.md) | куди дивитися під таймером: категорія → файл → перша команда |
| [`CHEATSHEET.md`](CHEATSHEET.md) | друкована шпаргалка 1-2 A4 по всіх категоріях |
| [`jeopardy/00-overview.md`](jeopardy/00-overview.md) | мапа: категорія → солвер набору → сторінка |
| [`jeopardy/01-web.md`](jeopardy/01-web.md) | Web |
| [`jeopardy/02-crypto.md`](jeopardy/02-crypto.md) | Crypto |
| [`jeopardy/03-forensics-stego.md`](jeopardy/03-forensics-stego.md) | Forensics / Stego / PCAP / Logs |
| [`jeopardy/04-reversing-pwn.md`](jeopardy/04-reversing-pwn.md) | Reversing / Pwn |
| [`jeopardy/05-osint.md`](jeopardy/05-osint.md) | OSINT / Git |
| [`jeopardy/06-encoding-misc.md`](jeopardy/06-encoding-misc.md) | Encoding / Misc |
| [`jeopardy/07-windows-rdp.md`](jeopardy/07-windows-rdp.md) | Windows / RDP: підключення без лагів + пошук даних |

## koth/

Окремий набір під **King of the Hill** (інше змагання) — перенесений у [`koth/`](koth/) без змін:
хендбуки Linux/Windows, візуальні мапи та робочий `kit/` (демон-утримувач гори, монітори, сканери).
Старт — [`koth/kit/README.md`](koth/kit/README.md).
