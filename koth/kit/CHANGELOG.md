# CHANGELOG — що зроблено, змінено і додано

Хронологія роботи над kit'ом. Технічне обґрунтування — у відповідних файлах
`docs/`, тут — що саме з'явилось, чому і чим перевірено.

Дата роботи: 13.11.2026 (напередодні BEST CTF, Львів, 14.11).
Середовище тестування: WSL Ubuntu 24.04 і `ubuntu:24.04` у podman на Kali 7.1.5.
**Нічого не запускалось на Windows-хості** — тільки у VM.

---

## 1. Створено з нуля

### 1.1 Утримання гори

| Файл | Рядків | Що робить |
|---|---:|---|
| `src/king/kingd.c` | 482 | статичний демон. `inotify` + `poll()` замість busy-loop. На кожному проході: знімає чужі bind/overlay-mount'и з `king.txt` і `/root` через `umount2(MNT_DETACH)`, чистить `FS_IMMUTABLE_FL\|FS_APPEND_FL`, переписує тег, `fsync`, ставить прапорці назад (з `--ro` — ще й bind-mount ro). `--once` для cron, `--status` для моніторингу, pidfile для чистого `kill`. |
| `src/king/kingguard.c` | 684 | `LD_PRELOAD`-гард через `/etc/ld.so.preload`. Перехоплює `open/openat/fopen/creat`, `unlink/rename/renameat2/link/linkat`, `mount`, `truncate`, `chmod/fchmod/fchmodat`, `chown`, `ioctl(FS_IOC_SETFLAGS)`, `readdir`/`readdir64`. |
| `src/king/test-king.sh` | 171 | 10 груп перевірок проти справжнього `/root/king.txt`. |
| `src/persist/kgremove.c` | 127 | статичний; прибирає `/etc/ld.so.preload`, який динамічний `rm` прибрати не може (він сам під хуком). |
| `src/monitor/procscan.c` | 167 | статичний; читає `/proc` сирими `getdents64`, тому бачить PID, приховані від захуканого `ps`. Режими `--hidden`, `--gid N`, `--compare`. |
| `src/persist/deploy.sh` | 108 | встановлення на ціль: `/root/.kc` (0700), тег у `/root/.kc/tag` **і** `/etc/kingguard.tag`, `kingd`, preload-шар, один cron-watchdog. Ідемпотентний, перезапуск через pidfile. |

### 1.2 Моніторинг

| Файл | Рядків | Секції |
|---|---:|---|
| `src/monitor/kothmon.sh` | 264 | `king`, `who`, `net`, `proc`, `hidden`, `tamper`, `auth`, `mounts`, `loot`, `flags` |
| `src/monitor/kothmon.ps1` | 351 | `monitor` (дашборд) і `hold` (утримання + `-Undo`) |

### 1.3 Сканери

| Файл | Рядків | Що робить |
|---|---:|---|
| `scripts/kothscan.sh` | 199 | CLI-адаптація `tottfiy/course-work` (18 сканерів) лише по своїй цілі. Бандли `web`/`host`/`code`/`all`, таймаут на кожну тулу, `-exclude-tags dos`, `-n` dry-run |
| `scripts/summarize.sh` | 83 | тріаж одного прогону за фіксованим пріоритетом |
| `scripts/install-tools.sh` | 77 | добрати 8 відсутніх тулз на Kali |
| `scripts/push.sh` | 109 | доставка kit'а на Kali; працює і з Windows-, і з POSIX-ssh |
| `scripts/normalize.sh` | 36 | прибрати CRLF (інакше bash падає на `$'\r'`) |
| `scripts/verify-kit.sh` | 30 | один прогін: LF + build + тести в контейнері |
| `scripts/remote-scan-test.sh` | 24 | прогін сканера проти локального сервера |
| `build.sh` | 67 | усе статично в `dist/`, нормалізація кінців рядків |

### 1.4 Доки

| Файл | Рядків |
|---|---:|
| `docs/PRIVESC-LINUX.md` | 1256 |
| `docs/PRIVESC-WINDOWS.md` | 1373 |
| `docs/PLAYBOOK.md` | 242 |
| `docs/PATCH.md` | 167 |
| `docs/RULES-MAP.md` | 100 |
| `docs/AD-GRAPH.md` | 87 |
| `docs/SCANNERS.md` | 65 |

---

## 2. Ключові рішення і чому саме так

| Рішення | Причина |
|---|---|
| `kingd`, `kgremove`, `procscan` — **статичні** | статичний бінарник не вантажить `/etc/ld.so.preload`, тому чужий руткіт його не бачить і не блокує. Це єдиний спосіб керувати зараженою машиною. |
| `kingguard.so` **не підробляє читання** `king.txt` | скоринг має бачити справжній inode/mtime/вміст. Підробка читання = очки не йдуть нікому, включно з нами. |
| `chattr +i` **без** `chmod 000` | immutable — штатна механіка KotH (handbook §12). Нечитабельний файл ламає нарахування всім трьом командам. |
| жодного `while true; pkill` | правила 3.3/3.5: DoS і ризик убити скоринг. |
| `deploy.sh` пише лише в `/root/.kc`, `/etc/ld.so.preload`, `/etc/cron.d/.kc` | мінімальний слід, відкат однією командою. |
| Windows: атомарний `icacls /inheritance:r /grant:r` | `icacls` застосовує обидва ключі одним `SetNamedSecurityInfo`, тож файл не буває без жодного ACE навіть на мить. |
| Windows: **жодного** `deny`-ACE | `Everyone`, `Users`, `Authenticated Users` містять `SYSTEM`, а deny перекриває allow → скоринг тихо перестає працювати. |
| прапорці гори читаються з `kingd --status`, не з `lsattr` | `lsattr` — динамічний бінарник на PATH, його підмінюють (техніка самурая). |
| `ps` матчиться по `comm`, не по `args` | `ps -eo args \| grep tmux` ловить власний командний рядок монітора. |

---

## 3. Виправлені баги (знайдені тестами, не при перегляді)

| # | Баг | Як виявився | Виправлення |
|---|---|---|---|
| 1 | `kingguard.so` не знав тегу й переписав гору на рядок `kingguard` | `kothmon.sh` показав `[NOT OURS] kingguard` після `deploy.sh` | тег читається з `/etc/kingguard.tag`, `/root/.kc/tag`, `/dev/shm/.kg.tag`; **fail-safe** — без тегу файл не чіпається взагалі |
| 2 | `pkill -f kingd` вбивав чужі шели, чий командний рядок згадує `kingd` | демон не стартував у тесті, лок тримав залишковий процес | pidfile `/dev/shm/.kc.pid`, запис **після** `daemon()`; `deploy.sh` і тест зупиняють через нього |
| 3 | `icacls /deny` для `Authenticated Users` блокував і `SYSTEM` | ручний прогін `-Mode hold` + звірка ACL | замінено на allow-list без deny |
| 4 | хендл у `kothmon.ps1 -Mode hold` звільнявся, бо локальна змінна збиралась GC | `-Undo` не відпускав файл | відокремлений процес-холдер + підтвердження готовності через файл-маркер (заміряно: готовий за 0.9–1.1 с) |
| 5 | `kothmon.sh` довіряв `lsattr` | підмінив `lsattr` скриптом, як у самурая: `no no no` | прапорці з `kingd --status` (`FS_IOC_GETFLAGS` сирими syscall'ами) + секція `tamper` |
| 6 | `ps \| grep tmux` ловив сам монітор | перший прогін показав власний командний рядок як «tmux-сесію» | матч по `comm` + пошук сокетів по типу файлу, не по імені |
| 7 | тест брав старі бінарники з `/root/koth-dist` | пройшов на старій версії `kingguard.so` і пропустив баг №1 | тест бере `dist/` з репозиторію |
| 8 | тест не зупиняв демон (демонізація: `$D` — уже мертвий батько) | «precondition failed» — насправді живий демон переписував підготовку | зупинка через pidfile + перевірка, що процес зник |
| 9 | Windows git записав усі `.sh` як `0644` | свіжий клон: `permission denied: ./scripts/normalize.sh` | `git update-index --chmod=+x` |
| 10 | `.gitattributes` вимагав CRLF для `.ps1`, а `normalize.sh --check` — LF | клон не проходив власну перевірку | `* text eol=lf` для всього |

---

## 4. Додано після розбору матеріалів

### 4.1 З нотаток самурая (`notes/`)

| Техніка | Де реалізовано |
|---|---|
| python `FS_IOC_SETFLAGS` (`0x40086602`) без `chattr` | §11.5.2; `kingd` робить те саме сирими syscall'ами |
| «mount trick» (bind чужого `king.txt`) | §11.5.3 + `kingd` знімає, `kingguard.so` перехоплює `mount()` |
| підміна `lsattr` | §11.5.1 + секція `tamper` у моніторі |
| `tail -F /dev/pts/N` (рекон за суперником) | §11.5.4 |
| збір прапорців поза `/root` | §11.5.5 + секція `flags` |

### 4.2 З райтапів (`quick-writeup/`) — прочитані повністю після зауваження

| Техніка | Звідки | Де |
|---|---|---|
| **перехоплення чужої tmux/screen-сесії через `TMUX=<socket>`** | Lion | §11.5.3b; монітор шукає unix-сокети по типу файлу і показує власника |
| `sudo pip install <тека>` → `setup.py` від root | Lion | §1.2 таблиця + рецепт |
| `apt-get -o APT::Update::Pre-Invoke::=/bin/sh` | GTFOBins | §1.2 |
| прапорці в `/usr/games/flag`, `/usr/local/games/flag`, `/geama/flag` | Fortune | Додаток A + секція `flags` |
| `vim.basic -c ':py3 ...'` | Food | §1.2 (було) |
| `pty.spawn` + `stty raw -echo` | Fireworks | чекліст (було) |
| `nmap --script` (бо `--interactive` видалено в ≥5.0) | Fireworks | §1.2 (було, з поправкою) |

### 4.3 Свідомо **не** взято

`cat /dev/urandom > /dev/pts/N`, циклічний `pkill -f`, `kernel.modules_disabled=1`,
ASCII-kickout, масовий `taskkill` — це DoS/саботаж спільної машини (3.3/3.5).
У документі є лише як «так робить суперник → ось захист», з `⚠ бан:`.

---

## 5. Виправлення у факт-чеку делегованих документів

Три агенти перевіряли доки на фактичні помилки. Що знайшли:

| Документ | Виправлено |
|---|---|
| `PRIVESC-LINUX` | нижня межа DirtyCow (`2.6.22`), точні гілки DirtyPipe, патч-версії nf_tables `CVE-2024-1086`, `polkit 0.105–0.120`, `needrestart 0.8–3.8`; `nmap --interactive` позначено як видалений у ≥5.0; `sudo cp` замінено на робочі GTFOBins-варіанти |
| `PRIVESC-WINDOWS` | канонічні назви привілеїв; Potato за білдами ОС (JuicyPotato до 1809, PrintSpoofer потребує Spooler, GodPotato — ні); `icacls` порядок ключів; ESC1–ESC8 + різниця ESC8/ESC11; Event ID 4624/4625/4672/4720/4732/4768/4769; `robocopy /B` синтаксис; `Get-LapsADPassword` vs легасі `Get-AdmPwdPassword` |
| `RULES-MAP` | відновлено точні цитати 3.2/3.3/3.5/3.6/4.2/4.3; **`chattr +i` перекласифіковано з «сірої зони» на «дозволено»** (це штатна механіка, файл лишається читабельним); прибрано посилання на неіснуюче правило «2.2» |
| `PATCH` | `in_array(..., true)`, `PDO::ATTR_EMULATE_PREPARES => false`, `app.run(debug=False)` + Jinja-контекст, `nginx -t` перед reload, `systemctl daemon-reload`; `busybox rm` замінено на статичний `kgremove` |

Також виправлено мою власну помилку в `RULES-MAP`: слово «прапорці» в правилах
означає **CTF-флаги**, а не file attributes.

---

## 6. Що перевірено і як

```
$ sudo TAG=cyberbublik ./build.sh --check
```
або `bash scripts/verify-kit.sh` (LF → build → тести в контейнері).

| # | Твердження | Результат |
|---|---|---|
| 1 | 10 атак запису через `LD_PRELOAD` (echo, printf, python, dd, chattr, chmod, rm, mv, ln, mount, truncate) | вміст наш |
| 2 | hardlink на inode гори | `EPERM` |
| 3 | читання `/etc/ld.so.preload` виглядає порожнім | так |
| 4 | `kingd --once` відновлює тег і прапорці | так |
| 5 | `kingd --status` exit 0 коли гора наша | так |
| 6 | затримка відновлення після чужого запису | **3–7 мс** |
| 7 | демон зупиняється через pidfile | так |
| 8 | bind-mount поверх `king.txt` знімається | так |
| 9 | 50 швидких записів програно суперником | так |
| 10 | без тегу бібліотека не чіпає файл (fail-safe) | так |
| 11 | тег читається з `/root/.kc/tag` | так |
| 12 | підмінений `lsattr` каже `no no no`, `kingd --status` — правду | так |
| 13 | `procscan --compare` бачить PID, невидимий для hooked-`ps` | так |
| 14 | `kgremove` прибирає самозахисний `ld.so.preload` | так |
| 15 | `deploy.sh` ідемпотентний, старий демон гине, новий піднімається | так |
| 16 | `kothmon.ps1 -Mode hold`: запис і видалення блокуються, `-Undo` відпускає | так |
| 17 | ACL після hold: лише User/Administrators/SYSTEM `(F)`, без deny | так |
| 18 | `kothscan.sh -b web` проти локального сервера: nmap/whatweb/nikto/nuclei відпрацювали, `summarize.sh` витягнув `.env` і версію сервера | так |
| 19 | чистий клон з GitHub → build → тести | **ALL PASS** |

Разом: **18 тверджень**, `ALL PASS` у WSL Ubuntu і в `ubuntu:24.04` (podman).

### Доказ по найважливішому багу

```
$ lsattr /root/king.txt          # підмінений суперником
no no no
$ /root/.kc/kingd -t cyberbublik --status
path=/root/king.txt content="cyberbublik" flags=i held=1
```

---

## 7. Правила: що дозволено, що бан

| Дія | Статус | Правило |
|---|---|---|
| `chattr +i`/`+a`, bind-mount ro на `king.txt` | **дозволено** | 3.3 — файл читається, скоринг працює |
| `chmod 000`, deny-ACE на читання | **бан** | ламає нарахування всім |
| одноразовий `pkill -KILL -t pts/N` | сіра зона | 3.3 — «перешкоджати з мірою» |
| `while true; do pkill; done` | **бан** | 3.3/3.5 — DoS |
| `cat /dev/urandom > /dev/pts/N` | **бан** | 3.3 |
| `iptables -A ... -j DROP` | **бан** | 3.3 пряма заборона |
| прибрати чужий `authorized_keys`/cron/SUID | **дозволено** | 3.3 — патчинг власного хоста |
| патч власного веб-додатку | **заохочується** | 3.3 |
| скан чужих `10.0.<інші>0.10`, `10.8.<інші>.x` | **бан** | 3.2/3.4 |
| AI-асистент під час етапу | **бан** | 3.6, 30% балів |

Повна таблиця з 13 дій — `docs/RULES-MAP.md`.

---

## 8. Джерела

| Джерело | Що взято |
|---|---|
| [vrkvlv/koth-handbook](https://github.com/vrkvlv/koth-handbook) | 15 базових блоків, структура етапу |
| [way-of-cybersamurai/king-of-the-hill-koth](https://way-of-cybersamurai.gitbook.io/main/red-team-notes/king-of-the-hill-koth/notes) — 4 нотатки + 5 райтапів | §4.1, §4.2 вище |
| [0xarnout/kingkit](https://github.com/0xarnout/kingkit) | ідея mount-trick, вміст `king.txt` як ціль захисту |
| [MatheuZSecurity/Singularity](https://github.com/MatheuZSecurity/Singularity) | схема «preload + приховування PID» |
| [tottfiy/course-work](https://github.com/tottfiy/course-work) | реєстр 18 сканерів → `kothscan.sh` |
| [mayfly277/pentest_ad_dark.svg](https://mayfly277.github.io/assets/blog/pentest_ad_dark.svg) | 475 вузлів AD-графа → `AD-GRAPH.md` |
| Survival Guide PDF | правила 3.x/4.x → `RULES-MAP.md` |
| `kabaneridev/pt-notes` | конспект sudo-CVE (знайдено в `/d/OMP/koth-prep`; частину файлів пізніше з'їв Defender — дзеркало лишилось на Kali в `~/koth-prep`) |

---

## 9. Відомі межі

1. `kingguard.so` не діє проти **статичних** бінарників конкурента — це фізика. Тому `kingd` (статичний) і cron-страховка існують окремо.
2. `kothmon.ps1 -Mode hold` перевірений парсингом, запуском і повним циклом hold/undo на Windows-хості, але **не** на реальній Windows-цілі KotH.
3. `install-tools.sh` не прогнаний до кінця: на Kali `sudo` просить пароль. 8 тулз лишились невстановленими (lynis, rkhunter, chkrootkit, testssl, dalfox, semgrep, bandit, trivy, trufflehog, linpeas).
4. Мережеві функції (`kothscan.sh -b host` через ssh до цілі) перевірені dry-run і локальним сервером, але не проти справжньої цілі змагання.
5. Windows-частина: жодного прогону на реальному Windows-хості — тільки синтаксис і логіка.

---

## 10. Стан репозиторію

```
8be05bb  kit: add the KotH techniques from the samurai writeups that were missing
a13b52a  Force LF for every text file
14bb8a9  kit: mark shell scripts executable in the index
ea61e8c  Add kit/: KotH hill holder, preload guard, monitors, scanners
```

Репозиторій: `vrkvlv/koth-handbook`, тека `kit/`.
Приватний, доступ `WRITE`.
