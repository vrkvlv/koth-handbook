# 🔤 ENCODING / MISC

Коли не зрозуміло, що це за кодування — спершу авто-визначення.

```bash
ctf cipher '<рядок>'                 # → cipher.py: magic-визначення + ланцюги
python3 $KIT/tools/cipher.py -f blob.txt --all
```

## Сайти

- **CyberChef** — gchq.github.io/CyberChef **(онлайн, працює й офлайн із збереженої сторінки)** —
  base64/32/16, URL, hex, ROR/ROL, XOR, **magic-режим** авто-визначення.
- **dCode.fr** **(онлайн)** — морзе, брайль, екзотичні кодування.

## Швидкі офлайн-команди

```bash
echo 'aGVsbG8=' | base64 -d           # base64
echo '68656c6c6f' | xxd -r -p          # hex → текст
echo 'hello' | rev                     # реверс
python3 -c "print(bytes.fromhex('...').decode())"
# ROT13:
tr 'A-Za-z' 'N-ZA-Mn-za-m' <<< 'uryyb'
```

## Підказки

- Довгий рядок з `=` на кінці → base64/base32.
- Лише `0-9a-f`, парна довжина → hex.
- Крапки/тире/пробіли → Morse (dCode).
- Текст, де літери «зсунуті» → Caesar/ROT (`cipher.py` або quipqiup).
- ASCII/Unicode таблиці, base-конвертери — **(онлайн)** на всяк випадок.
