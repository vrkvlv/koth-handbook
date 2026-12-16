# 🔑 CRYPTO

## Першим — автосолвер набору

```bash
ctf cipher '<ciphertext>'                 # лаунчер → cipher.py
python3 $KIT/tools/cipher.py -f blob.txt  # з файлу
python3 $KIT/tools/cipher.py '...' --depth 4 --key SECRET   # глибші ланцюги / відомий ключ Vigenere
```
`cipher.py` сам пробує ланцюги кодувань, XOR, класичні шифри, Morse і показує кандидатів за оцінкою.

## Сайти (часто швидше за код) — усе (онлайн)

- **dCode.fr** — найбільший авто-рішач шифрів (Цезар, Віженер, підстановка, морзе, сотні інших).
- **CyberChef** — gchq.github.io/CyberChef — «швейцарський ніж» кодувань; **працює й офлайн**, якщо
  завантажити сторінку наперед.
- **factordb.com** — готові розклади чисел для RSA.
- **quipqiup.com** — автоматична підстановка (monoalphabetic).
- **hashes.com / crackstation.net** — пошук/крек хешів за базою.
- **Boxentriq / Cryptii** — визначення й розшифровка шифрів.

## Інструменти (локально)

| Інструмент | Для чого |
|---|---|
| `cipher.py`, `encdec.py`, `xor_brute.py`, `rsa.py` (набір) | офлайн-солвери |
| **RsaCtfTool** | автоатаки на RSA (Wiener, Hastad, common modulus…) |
| **ciphey** | автовизначення й розшифровка |
| **hashcat / john** | крек хешів і паролів офлайн |
| **python + pycryptodome**, **SageMath** | нестандартна крипта |

## RSA — швидкий маршрут

```bash
# слабке n → розклад
# 1) factordb.com (онлайн) за значенням n
# 2) офлайн:
python3 $KIT/tools/rsa.py            # якщо є у наборі: передай n, e, c
RsaCtfTool --publickey key.pub --uncipher flag.enc
RsaCtfTool -n <n> -e <e> --uncipher <c> --private
```

## Хеші

```bash
hashid '<hash>'                       # визначити тип
hashcat -m <mode> hash.txt rockyou.txt
john --wordlist=rockyou.txt hash.txt
# або crackstation.net / hashes.com (онлайн) за базою
```
