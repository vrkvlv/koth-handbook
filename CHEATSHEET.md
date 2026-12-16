# CHEATSHEET — друкована шпаргалка

> Для друку: 1-2 сторінки A4. Найгарячіше по всіх категоріях. Деталі — у `jeopardy/*.md`.

## Рефлекс
```
ctf <файл>        авто-тул за типом + точна команда
ctf <слово>       пошук по довіднику
ctf cipher 'txt'  розшифрувати
file X; strings -n6 X | grep -iE 'flag|\{'
```

## Web
```
ffuf -u http://T/FUZZ -w common.txt -mc 200,301,302,403
gobuster dir -u http://T -w wl.txt -x php,txt
sqlmap -u 'http://T/i?id=1' --batch --dbs ; --dump
arjun -u http://T/page            # приховані параметри
```
Вектори: `' OR 1=1-- -` · LFI `../../etc/passwd`, `php://filter...` · SSTI `{{7*7}}` · cmdi `;id` `$(id)` · XXE · SSRF `127.0.0.1`.

## Crypto / Encoding
```
ctf cipher '<текст>'              # dCode.fr / CyberChef magic (онлайн)
echo X | base64 -d ; echo H | xxd -r -p
RsaCtfTool --publickey k.pub --uncipher c   # factordb.com за n
hashid H ; hashcat -m M H rockyou.txt ; john --wordlist=rockyou.txt H
```

## Forensics / Stego / PCAP
```
ctf img.png     → stego.py         binwalk -e img ; zsteg -a img
strings; exiftool; steghide extract -sf j.jpg ; stegseek j.jpg rockyou.txt
ctf cap.pcap    → exfil.py         wireshark: Follow TCP Stream / Export Objects
ctf sys.log     → logtriage.py     vol3 -f dump windows.pslist
```

## Reversing / Pwn
```
ctf ./bin → binprof.py ; checksec ./bin ; ghidra
ROPgadget --binary ./bin | grep 'pop rdi'
pwn: from pwn import *; p=remote(H,P)      # скелет pwn_template.py
```

## OSINT
```
sherlock NICK ; maigret NICK
ctf ./repo → gitdig.py ; git log --all ; trufflehog git file://./repo
exiftool photo.jpg        # GPS/час (локально)
crt.sh / Shodan / Wayback / TinEye (онлайн)
```

## Windows / RDP (знайти дані)
```
evil-winrm -i T -u u -p 'p'        # шелл замість лагучого RDP
xfreerdp /v:T /u:u /p:'p' /cert:ignore /network:modem -wallpaper -themes /bpp:16
# PowerShell пошук:
gci C:\Users -Recurse -ErrorAction SilentlyContinue | ? {$_.Name -match 'flag|pass'}
gci C:\Users -Recurse -File -EA SilentlyContinue | Select-String 'flag\{' -List
gci C:\Users -Recurse -File -EA SilentlyContinue | sort LastWriteTime -desc | select -First 30
# cmd: dir /s /b C:\*.txt | where /r C:\ flag.txt | findstr /s /i /m "flag{" C:\Users\*.*
ctf Security.evtx → evtx.py --logons
# ЗЛИЙ ПРОЦЕС (імʼя+шлях+батько+cmdline):
Get-CimInstance Win32_Process | Select ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine | ft -Auto -Wrap
# підозра: системне імʼя НЕ з C:\Windows, одруківка (svch0st), батько explorer/powershell, cmdline -enc/IEX/URL, без підпису
# авто-розбір: додай | ConvertTo-Csv -NoTypeInformation → встав у ctf web → вкладка «Процеси»
netstat -ano | findstr LISTENING          # + tasklist /fi "pid eq N"
# буфер RDP завис: на хості → taskkill /im rdpclip.exe /f ; rdpclip.exe
```

---
**ШІ-чати/ШІ-режими заборонені.** Решта інструментів і сайтів — дозволені.
