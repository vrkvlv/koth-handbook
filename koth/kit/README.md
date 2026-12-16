# bestctf-koth — набір для King of the Hill

Робочий комплект під BEST CTF '26 (Львів, 14.11.2026): 5 етапів × 1 год, 3 команди на одній машині.
Ціль етапу — root і **утримання** `/root/king.txt` (Linux) або еквівалента (Windows).

```
docs/
  USAGE.md             покроковий гайд: від встановлення до утримання гори
  visual.html          візуальний довідник (схема шарів, таймлайн, таблиці)
  PLAYBOOK.md          таймлайн етапу 60 хв, що робити в кожну хвилину
  PRIVESC-LINUX.md     root на Linux: тріаж → вектори → CVE-таблиця
  PRIVESC-WINDOWS.md   root на Windows: токени, сервіси, ADCS, king.txt
  SCANNERS.md          які сканери запускати і що з них — бан
  SETUP-WSL.md         встановлення + команди запуску тулз на WSL Ubuntu (не Kali)
  AD-GRAPH.md          стиснутий AD-граф mayfly277 + що з нього застосовне
  RULES-MAP.md         правила → дії: дозволено / сіра зона / бан
  PATCH.md             як закрити дірку й не вбити скоринг
src/
  king/kingd.c         демон-утримувач гори (static)
  king/kingguard.c     LD_PRELOAD-перехоплювач записів у king.txt
  king/test-king.sh    8 груп тестів проти справжнього king.txt
  persist/kgremove.c   зняти LD_PRELOAD-руткіт (static)
  persist/deploy.sh    встановлення/відкат kit'а на цілі
  monitor/procscan.c   PID-и повз захуканий ps (static)
  monitor/kothmon.sh   дашборд Linux
  monitor/kothmon.ps1  дашборд + утримання гори на Windows
scripts/
  kothscan.sh          один прогін сканерів по своїй цілі
  summarize.sh         стиснути прогін у 60 рядків тріажу
  install-tools.sh     добрати тулзи на Kali
  push.sh              доставка kit'а на Kali по ssh
  teamenv.sh           своя VPN-адреса і ціль (10.8.<G>.x -> 10.0.<G>0.10)
  normalize.sh         прибрати CRLF (інакше bash падає на $'\r')
  verify-kit.sh        повна перевірка kit'а одним прогоном
build.sh               зібрати все у dist/ (+ --check прогнати тести)
scripts/verify-kit.sh  один прогін: LF-перевірка + build + тести в контейнері
```

## Швидкий старт

```bash
# 1. зібрати (у VM: WSL/Linux, не на Windows-хості)
./build.sh                 # тільки компіляція, без root
sudo ./build.sh --check   # + тести (пишуть /root/king.txt і ld.so.preload)

# 2. доставити на Kali
bash scripts/push.sh --dest kali@192.168.157.133 -i /mnt/c/Users/User/.ssh/kali_ctf

# 3. на Kali — сканери (push кладе kit у ~/ctf/kothkit)
ssh kali 'cd ~/ctf/kothkit && ./kothscan.sh -H 10.0.<G>0.10 -b web && ./summarize.sh ./runs/latest'

# 4. на цілі, коли є root
cd /root/.kc && bash deploy.sh          # тег за замовчуванням: mohyla
/root/.kc/kothmon.sh -t mohyla

# без жодного файлу на цілі (скрипт їде по stdin):
# ssh -T root@TARGET 'bash -s -- -l 1 -o -' < kothmon.sh
```

## Ключові рішення і чому саме так

| Рішення | Причина |
|---|---|
| `kingd` статичний | статичний бінарник не вантажить `/etc/ld.so.preload`, тому чужий руткіт його не бачить і не блокує |
| `kingguard.so` не підробляє читання | скоринг має бачити справжній inode/mtime/вміст, інакше очки не йдуть нікому |
| `kgremove` статичний | якщо preload уже стоїть, то `rm`, `cat`, `sed` — усі захукані й не приберуть його |
| `procscan` читає `/proc` сирими `getdents64` | захукані `ps`, `ls`, `top` брешуть однаково, тому їх взаємна перевірка нічого не дає |
| `chattr +i` без `chmod 000` | immutable — штатна механіка KotH; нечитабельний файл ламає нарахування всім |
| **скрипта для кіку немає** | правило 3.5 забороняє цикли вбивства процесів; кік прибирає сесію, а не доступ. Замість нього — прибрати чужий ключ/пароль/cron |
| **скрипти їдуть по stdin** | `ssh -T host 'bash -s' < script.sh`: на цілі не лишається файлу, а root цілі не читає наш інструментарій |
| жодного `while true; pkill` | правило 3.3/3.5: DoS і ризик убити скоринг |
| `deploy.sh` пише в `/root/.kc`, `/etc/ld.so.preload`, `/etc/cron.d/.kc` | мінімальний слід, легко прибрати однією командою |

## Відкат

```bash
# [Target]
/root/.kc/kgremove --purge            # зняти preload (статичний, інакше не вийде)
pkill -f /root/.kc/kingd
rm -rf /root/.kc /etc/cron.d/.kc
chattr -i -a /root/king.txt
```

## Що перевірено і як

| Перевірка | Результат |
|---|---|
| `test-king.sh` (8 груп: write/append/chattr/rm/mv/ln/mount, secret hiding, `--once`, `--status`, демон, bind-mount, 50 швидких записів) | усі PASS |
| затримка відновлення гори | ~10 мс при `--interval 100` |
| `kgremove` проти реального `/etc/ld.so.preload`, який сам себе захищає | прибирає, динамічні тули — ні |
| `procscan --compare` проти PID із `gid=5005`, прихованого hooked-`ps` | знаходить |
| `kothmon.sh` під завантаженим preload | коректно показує hidden PID і `ld.so.preload` |
| `kothmon.ps1` | парситься, `-Mode monitor -Once` запускається |
| `kothscan.sh` | реальний прогін `web` на Kali проти локального `http.server`: nmap/whatweb/nikto/nuclei відпрацювали, `summarize.sh` витягнув `.env` і версію сервера |
| `src/king/test-king.sh` у WSL Ubuntu і в ubuntu:24.04 (podman) | `ALL PASS`, 18 перевірок; відновлення гори 4–7 мс |
| `deploy.sh` | встановлення + ідемпотентний перезапуск + відкат у контейнері |
| `kothmon.sh` | розділ `king` показує `[ok]` після `deploy.sh` (раніше ловив тег `kingguard` — був баг) |
| `kothmon.ps1 -Mode hold` | запис і видалення блокуються, ACL = лише User/Administrators/SYSTEM(F), `-Undo` справді відпускає |
| `kothmon.ps1 -Mode monitor` | запускається, парситься, показує king/sessions/net/procs |
| підміна `lsattr` (техніка самурая) | `lsattr` каже `no no no`, `kingd --status` дає `flags=i` — моніторинг показує правду (`via kingd`) |
| секція `tamper` у моніторі | знайшла підмінений `lsattr` як `SCRIPT(!) lsattr` + свіжозмінений бінарник |

## Джерела: що звідки взято

| Джерело | Що взято | Де в kit |
|---|---|---|
| [way-of-cybersamurai/king-of-the-hill-koth](https://way-of-cybersamurai.gitbook.io/main/red-team-notes/king-of-the-hill-koth/notes) (4 нотатки + 5 райтапів) | `chattr`/immutable-механіка гори, python-`FS_IOC_SETFLAGS` без `chattr`, «mount trick», підміна `lsattr`, `vim.basic`/`pico` escapes, `tail -F /dev/pts`, збір прапорців, «kickout&fun» — з позначкою, що заборонено | `docs/PRIVESC-LINUX.md` §11.5 (новий), §1.2, §12; `src/monitor/kothmon.sh` секції `tamper`, `flags` |
| [0xarnout/kingkit](https://github.com/0xarnout/kingkit) | ідея mount-trick + вміст `king.txt` як цілі захисту | `kingd` знімає чужі mount'и; `kingguard.so` перехоплює `mount()` |
| [MatheuZSecurity/Singularity](https://github.com/MatheuZSecurity/Singularity) | схема «preload + приховування PID» | `kingguard.so`, `procscan` |
| [vrkvlv/koth-handbook](https://github.com/vrkvlv/koth-handbook) | 15 базових блоків, структура етапу | `docs/PLAYBOOK.md` (таймлайн переписано під 5×60 хв і правила BEST) |
| [tottfiy/course-work](https://github.com/tottfiy/course-work) | реєстр 18 сканерів, ідея єдиного прогону | `scripts/kothscan.sh` + `summarize.sh` (переписано з FastAPI-UI у CLI) |
| [mayfly277/pentest_ad_dark.svg](https://mayfly277.github.io/assets/blog/pentest_ad_dark.svg) | 475 вузлів AD-графа | `docs/AD-GRAPH.md` (стиснуто + відсіяно те, що на KotH = бан) |
| Survival Guide (PDF) | правила 3.x / 4.x | `docs/RULES-MAP.md` |
| наше | `kingd`, `kgremove`, `procscan`, `kothmon.*`, `deploy.sh`, тести | `src/`, `scripts/` |

> Нотатки самурая — це записи з THM/HTB KotH, де **один** гравець на машині. Три з них
> (`cat /dev/urandom > /dev/pts/N`, циклічний `pkill`, `kernel.modules_disabled=1`)
> прямо порушують правила BEST CTF (3.3/3.5), тому в kit вони є лише як «так робить
> суперник — ось захист», з `⚠ бан:` і легальною альтернативою.

## Межі

- Тестувалось у WSL Ubuntu (root) і на Kali 7.1.5 — тобто **у VM**, не на Windows-хості.
- `kingguard.so` не працює проти статичних бінарників конкурента — це фізика, не баг; тому `kingd` і страхувальний cron існують окремо.
- `-Mode hold` у `kothmon.ps1` перевірений лише парсингом і запуском у режимі моніторингу: реальний ACL-hold потребує Windows-цілі, на якій можна грати.
