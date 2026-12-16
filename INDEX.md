# INDEX — куди дивитися під таймером

> Під стресом не гортай довгі файли. Почни звідси.

## 0. Перший рефлекс на будь-який артефакт
```bash
ctf <файл>        # сам обере тул і покаже точну команду
ctf <слово>       # пошук по всьому довіднику
ctf web           # веб-інтерфейс: підключення до цілі + автосолвер + шпаргалки
```

## 1. Категорія → файл → перша команда

| Що в завданні | Відкрий | Перша дія |
|---|---|---|
| Картинка, аудіо, дивний файл | [03-forensics-stego.md](jeopardy/03-forensics-stego.md) | `ctf file.png` → `stego.py` |
| Шифр / незрозумілий текст | [02-crypto.md](jeopardy/02-crypto.md) · [06-encoding-misc.md](jeopardy/06-encoding-misc.md) | `ctf cipher '<текст>'` |
| Сайт / URL | [01-web.md](jeopardy/01-web.md) | `ffuf` + Burp, далі вектор |
| .pcap | [03-forensics-stego.md](jeopardy/03-forensics-stego.md) | `ctf cap.pcap` → `exfil.py`; Wireshark |
| Бінарник (ELF/PE) | [04-reversing-pwn.md](jeopardy/04-reversing-pwn.md) | `ctf ./bin` → `binprof.py`; Ghidra |
| Pwn (є host:port) | [04-reversing-pwn.md](jeopardy/04-reversing-pwn.md) | `checksec`, pwntools |
| Git-репо | [05-osint.md](jeopardy/05-osint.md) | `ctf ./repo` → `gitdig.py` |
| Нік / пошта / домен / фото | [05-osint.md](jeopardy/05-osint.md) | sherlock / crt.sh / exiftool |
| Windows-машина по RDP | [07-windows-rdp.md](jeopardy/07-windows-rdp.md) | шелл (evil-winrm) або `xfreerdp` |
| Знайти «злий» процес на Windows | [07-windows-rdp.md](jeopardy/07-windows-rdp.md) | `Get-CimInstance … \| ConvertTo-Csv` → `ctf web` вкладка **Процеси** (підсвітить підозрілі) |
| Буфер обміну RDP не працює | [07-windows-rdp.md](jeopardy/07-windows-rdp.md) | перезапуск `rdpclip.exe` / `/drive` / шелл |
| .evtx / Windows-логи | [07-windows-rdp.md](jeopardy/07-windows-rdp.md) | `ctf log.evtx` → `evtx.py` |
| Логи (auth/syslog/web) | [03-forensics-stego.md](jeopardy/03-forensics-stego.md) | `ctf file.log` → `logtriage.py` |

## 2. Якщо не зрозуміло, що це
```bash
file ARTIFACT              # тип
ctf ARTIFACT               # → solve.py рекурсивно розкрутить до прапора
strings -n 6 ARTIFACT | grep -iE 'flag|ctf|\{'
```

## 3. Де що лежить
- `jeopardy/` — довідники по категоріях (цей репо).
- `CHEATSHEET.md` — найгарячіше на 1-2 сторінки, під друк.
- `scripts/ctf` — лаунчер+пошук; `scripts/ctf.conf` — шлях до солверів.
- `koth/` — окремий King-of-the-Hill набір (інше змагання).
- Солвери (`solve.py`, `stego.py`, …) — у наборі KyivCapitals, `ctf where` покаже шлях.

## 4. Правило
Усі інструменти/сайти тут дозволені як заздалегідь підготовлені матеріали.
**ШІ-чати/ШІ-режими — заборонені.**
