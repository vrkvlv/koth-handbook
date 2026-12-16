# 🖼 FORENSICS / STEGO / PCAP / LOGS

## Першим — солвери набору

```bash
ctf picture.png              # → stego.py (LSB, дані після EOF, PNG-чанки, EXIF)
ctf capture.pcap             # → exfil.py (DNS-тунелі, ICMP-канали, беконінг)
ctf server.log               # → logtriage.py (auth/syslog/web)
python3 $KIT/tools/stego.py picture.png --dump out/
python3 $KIT/tools/exfil.py capture.pcap --reconstruct evil.com
python3 $KIT/tools/proto.py blob.bin          # невідомий протокол: визначає фреймінг
python3 $KIT/tools/ics.py plc.pcap --only-commands   # IEC-104/Modbus/DNP3/S7/MQTT
python3 $KIT/tools/logtriage.py /var/log --auth
```

## Stego — ручні інструменти (локально)

| Інструмент | Для чого |
|---|---|
| `file`, `strings`, `exiftool` | тип файлу, рядки, метадані (прапор часто тут) |
| `binwalk` / `foremost` | знайти й витягти вкладені файли |
| `steghide extract -sf` | стего в JPG (з паролем/без) |
| `stegseek` | брут пароля steghide за wordlist |
| `outguess` | ще один JPG-стего |
| `zsteg` | LSB-стего у PNG/BMP |
| `stegsolve` | перегляд по бітах/каналах |
| `pngcheck` | биті/сховані чанки PNG |

```bash
file art.png; strings -n 6 art.png | less; exiftool art.png
binwalk -e art.png                 # авто-екстракт
steghide extract -sf secret.jpg    # спитає пароль (порожній — Enter)
stegseek secret.jpg rockyou.txt    # брут пароля
zsteg -a art.png                   # всі LSB-режими
```

## PCAP (локально)

- **Wireshark / tshark** — `Follow TCP Stream`, `File → Export Objects → HTTP`.
- `exfil.py` / `ics.py` / `proto.py` — коли tshark не розбирає протокол.

## Пам'ять

- **volatility3** — аналіз дампів пам'яті (`windows.pslist`, `windows.filescan`, `.cmdline`).

## Сайти

- **Aperi'Solve** — aperisolve.com **(онлайн)** — проганяє картинку через усі стего-інструменти разом.
- **StegOnline** **(онлайн)** — LSB та шари зображення у браузері.
- **FotoForensics** **(онлайн)** — ELA-аналіз зображень.
- **hashes.com** **(онлайн)** — крек пароля архіву за хешем.
