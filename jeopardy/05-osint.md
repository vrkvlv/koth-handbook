# 🧭 OSINT

> OSINT майже весь **(онлайн)**. Без інтернету працюють лише локальні: `exiftool`, `git`, `whois`/`dig`
> (якщо є DNS), і `gitdig` з набору по вже клонованому репо.

## Git / репозиторії

```bash
ctf /path/to/repo             # → gitdig.py (видалені файли, dangling-коміти, секрети)
python3 $KIT/tools/gitdig.py https://host/repo.git     # клонує й копає
git log --all --oneline; git show <commit>             # історія; видалене часто у старих комітах
trufflehog git file://./repo ; gitleaks detect -s ./repo
```

## Люди / нікнейми / пошта

- **Sherlock, Maigret** — пошук нікнейму по сотнях сайтів (локальні тули).
- **WhatsMyName** — whatsmyname.app **(онлайн)**; **Namechk / usersearch.org** **(онлайн)**.
- **Hunter.io** **(онлайн)** — пошта за доменом; **Have I Been Pwned** **(онлайн)** — витоки.
- **IntelligenceX (intelx.io), DeHashed** **(онлайн)** — пошук по витоках/документах.

```bash
sherlock <nickname>
maigret <nickname>
```

## Зображення / геолокація — усе (онлайн)

- **Google Lens, Yandex Images, TinEye** — зворотний пошук фото.
- `exiftool photo.jpg` — GPS і час зйомки з метаданих (локально!).
- **Google Maps / Street View, SunCalc, overpass-turbo** — визначення місця.

## Домени / організації / блокчейн — усе (онлайн)

- **crt.sh** — піддомени через сертифікати; **DNSdumpster**.
- **Shodan / Censys** — що «світиться» в інтернеті у цілі.
- `whois`, `dig` — домени й DNS (локально, якщо є мережа).
- **Etherscan, Blockchair, mempool.space** — блокчейн-транзакції (ETH/BTC).

## GitHub

- **GitHub Search + dork-и** **(онлайн)** — код, автори, коміти.
