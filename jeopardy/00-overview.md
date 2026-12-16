# Jeopardy — огляд і мапа набору

Довідник на змагання. Усе тут — звичайні інструменти й сайти, **дозволені як заздалегідь підготовлені
матеріали**. Заборонені лише ШІ-чати/ШІ-режими (ChatGPT, AI Overview тощо).

Позначка **(онлайн)** = потрібен інтернет. Якщо на майданчику інтернету немає — спирайся на локальні
інструменти (без позначки) і на солвери набору.

## Головне: спершу — автосолв

Перш ніж копатися вручну, кинь артефакт у рекурсивний автосолв. Він сам розкручує вкладеність
(zip у png, base64 у zip, XOR поверх) до прапора й показує весь ланцюг:

```bash
ctf challenge.png            # лаунчер сам обере тул за типом файлу
# або напряму:
python3 $KIT/tools/solve.py challenge.png --deadline 120 --out loot/
```

## Мапа: категорія → солвер набору → сторінка довідника

| Категорія | Солвер (KyivCapitals) | Що робить | Довідник |
|---|---|---|---|
| Будь-що (перший прохід) | `solve.py` | рекурсивний автосолв до прапора | цей файл |
| Web | (ручні тули, локально) | sqli/lfi/ssti/xss/… | [01-web.md](01-web.md) |
| Crypto | `cipher.py` | ланцюги кодувань, XOR, класика, Morse | [02-crypto.md](02-crypto.md) |
| Forensics / Stego | `stego.py` | LSB, дані після EOF, PNG-чанки, EXIF | [03-forensics-stego.md](03-forensics-stego.md) |
| Protocols / ICS | `proto.py`, `ics.py` | фреймінг невідомого протоколу; IEC-104/Modbus/DNP3 | [03-forensics-stego.md](03-forensics-stego.md) |
| Exfil (pcap) | `exfil.py` | DNS-тунелі, ICMP-канали, беконінг | [03-forensics-stego.md](03-forensics-stego.md) |
| Logs | `logtriage.py` | auth.log, syslog, веб-логи | [03-forensics-stego.md](03-forensics-stego.md) |
| Windows evtx | `evtx.py` | парсер .evtx без Windows | [07-windows-rdp.md](07-windows-rdp.md) |
| Reversing / Pwn | `binprof.py` | ELF/PE, checksec, секції, дизасм | [04-reversing-pwn.md](04-reversing-pwn.md) |
| Свій код (A/D) | `sast.py` | небезпечні місця перед Attack/Defense | [04-reversing-pwn.md](04-reversing-pwn.md) |
| Git / репозиторії | `gitdig.py` | видалені файли, dangling-коміти, секрети | [05-osint.md](05-osint.md) |
| OSINT | (сайти + dork-и) | люди, домени, зображення, блокчейн | [05-osint.md](05-osint.md) |
| Encoding / Misc | `cipher.py`, CyberChef | base64/hex/XOR/morse, авто-визначення | [06-encoding-misc.md](06-encoding-misc.md) |
| Windows / RDP | (xfreerdp + WinRM) | підключення без лагів, пошук даних на машині | [07-windows-rdp.md](07-windows-rdp.md) |

> Солвери живуть у наборі **KyivCapitals** (не в цьому репо). Шлях до нього — у
> [`scripts/ctf.conf`](../scripts/ctf.conf). Лаунчер `ctf` і прямий виклик `python3 $KIT/tools/…`
> роблять одне й те саме; лаунчер лише сам обирає тул за типом файлу й показує точну команду.

## Швидкий пошук по довіднику під таймером

```bash
ctf <слово>        # grep по всіх .md цього репо: файл:рядок + заголовок секції
```
