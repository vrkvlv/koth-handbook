# AD-граф (mayfly277/pentest_ad_dark.svg) — що з нього брати для KotH

Джерело: [mayfly277.github.io/assets/blog/pentest_ad_dark.svg](https://mayfly277.github.io/assets/blog/pentest_ad_dark.svg) — 475 підписів на вузлах, дерево рішень «що маю → що роблю далі». Нижче скелет у текстовому вигляді + чесна оцінка, що з цього взагалі застосовне на KotH із **однією** машиною і **однією годиною**.

> **Адресація (правило 3.2).** Наша підмережа `10.8.<G>.x` → наша ціль `10.0.<G>0.10`
> (напр. `10.8.1.x → 10.0.10.10`, `10.8.8.x → 10.0.80.10`). Нижче `<G>` — номер нашої
> групи; підстав його один раз. Чужі `10.0.<інші>0.10` і `10.8.<інші>.x` — не чіпати.

## 1. Скелет графа (вузол → ребро → вузол)

```
no credentials
  ├─ Scan Network ──► cme smb <range> / nmap -Pn -sV --top-ports 50
  ├─ find AD IP    ──► nmcli dev show / nslookup -type=SRV _ldap._tcp.dc._msdcs.<domain>
  ├─ zone transfer ──► dig axfr <domain> @<ns>
  ├─ guest/null smb ─► enum4linux -a -u "" -p "" <dc>
  └─ ldap enum     ──► nmap --script "ldap* and not brute" / ldapsearch -x -h <ip> -s base
        │
got username but no password
  ├─ user list ──────► enum4linux -U / krb5-enum-users
  ├─ Password spray ─► cme smb <dc> -u user.txt -p password.txt --no-bruteforce
  └─ ASREPRoast ─────► GetNPUsers.py -> hashcat -m 18200
        │
got credentials
  ├─ enumerate ──────► bloodhound-python -c all / PowerView / pingcastle
  ├─ Kerberoast ─────► GetUserSPNs.py -> hashcat -m 13100
  ├─ ACL abuse ──────► GenericAll / GenericWrite / WriteDACL / ForceChangePassword / Self
  ├─ ADCS ───────────► certipy find -> ESC1..ESC8
  ├─ LAPS ───────────► cme ldap --module laps / Get-LapsADPassword
  ├─ MSSQL ──────────► xp_cmdshell / EXECUTE AS / link crawl
  └─ relay/coercion ─► PetitPotam/PrinterBug -> ntlmrelayx -> LDAP(S) / ADCS HTTP
        │
got administrator access on one machine
  ├─ local secrets ──► lsassy / procdump+mimikatz / SAM+LSA
  ├─ SeImpersonate ──► PrintSpoofer / GodPotato / RoguePotato
  ├─ SeBackup ───────► reg save / diskshadow + robocopy /B
  └─ delegation ─────► unconstrained / constrained (S4U) / RBCD
        │
Domain admin ──► dcsync / ntds.dit ──► Golden ticket / Skeleton key / Custom SSP / DSRM / DCShadow
        │
Enterprise admin ──► trust key ──► extra SIDs ──► Forest to Forest
```

## 2. Що з цього реально працює на KotH

| Вузол графа | На KotH | Чому |
|---|---|---|
| Scan Network, find AD IP | **так** | але тільки `10.0.<G>0.10`; `/24` — ⚠ бан 3.3 |
| guest/null SMB, ldap enum | **так** | одна машина, швидко: `enum4linux -a -u "" -p ""` |
| ASREPRoast / Kerberoast | **якщо є KDC** | на single-box KotH рідко; 2 хв на перевірку, не більше |
| Password spray | **ні** | ⚠ бан 3.9 — брутфорс; плюс блокування акаунтів ламає скоринг для всіх |
| ACL abuse, ADCS | тільки з доменом | вимагає DC; на однохостовому етапі — ні |
| relay / coercion (PetitPotam, mitm6, responder) | **ні** | ⚠ бан 3.3 — отруєння спільної мережі зачепить конкурентів і платформу |
| SeImpersonate → Potato | **так** | найшвидший локальний шлях до SYSTEM; 2–5 хв |
| SeBackup → reg save / diskshadow | **так** | читає SAM/SYSTEM без експлойта |
| local secrets (lsassy, procdump) | **так** | часто вже є адмін-креденшели суперників у памʼяті |
| dcsync | ні, якщо немає DC | — |
| Golden/Silver ticket, Skeleton key, DCShadow | ні | зміна домену = руйнування спільної гри, ⚠ бан 3.3 |

**Правило:** граф — це карта для повноцінного AD-пентенту. На KotH з однією машиною з нього беруться рівно три гілки: `local secrets`, `SeImpersonate`, `SeBackup`. Решта — довідник на випадок, якщо ціль виявиться DC-лабом.

## 3. Мінімальний AD-набір у рюкзаку (якщо домен усе-таки є)

```bash
# [Kali] швидкий enum без брутфорсу
nxc smb 10.0.<G>0.10 -u '' -p ''            # null session
nxc smb 10.0.<G>0.10 -u 'guest' -p ''       # guest
nxc ldap 10.0.<G>0.10 -u '' -p '' --query '(objectClass=*)' 2>/dev/null | head

# [Kali] з одним валідним юзером (без пароля) — тільки якщо є KDC
GetNPUsers.py <domain>/ -usersfile users.txt -format hashcat -outputfile asrep.txt

# [Kali] з креденшелами — 3 команди, не більше
bloodhound-python -d <domain> -u <user> -p '<pass>' -gc <dc> -c DCOnly --zip
certipy find -u <user>@<domain> -p '<pass>' -dc-ip <dc> -vulnerable -stdout
nxc ldap <dc> -u <user> -p '<pass>' --module laps
```

## 4. Чого в графі немає, а на KotH треба

Граф закінчується на «Enterprise admin». Для KotH ціль інша — **утримати `/king.txt`**. Тому після `Domain admin`/`SYSTEM` дивись не §«Persistance» графа (Golden ticket, Skeleton key — це ⚠ бан), а:

- `deploy.sh` — статичний `kingd` + `kingguard.so` (див. `docs/PATCH.md` §11–13 для прибирання чужого);
- `kothmon.ps1 -Mode hold` — Windows-еквівалент;
- `docs/PLAYBOOK.md` — таймлайн етапу.

Тобто граф дає **як зайти**, а `PLAYBOOK.md` — **що робити перші 60 хвилин**.
