# BEST CTF '26 KotH — Посібник із безпечного патчингу сервісів

> Згідно з правилом 3.3, захист хоста полягає у закритті вразливостей, а не в руйнуванні сервісів.
> **Золоте правило:** сервіс завжди залишається живим і відповідає (200 OK / валідний сокет).

---

## 1. Порядок дій під час патчингу (Order of Operations)

1. **Snapshot:** Створити резервну копію коду чи конфігурації:
   `[Target] cp -a /var/www/html /var/www/html.bak_$(date +%s)`
2. **Patch:** Внести мінімальні точкові правки (whitelist параметрів, prepared statements, debug=False).
3. **Restart / Reload:** Перевірити синтаксис та перезавантажити сервіс:
   `[Target] nginx -t && systemctl reload nginx && systemctl restart php8.2-fpm`
4. **Verify Response:** Переконатися, що легітимний сервіс віддає коректний код:
   `[Target] curl -sS -o /dev/null -w "%{http_code}\n" http://127.0.0.1/` (очікується: `200`)
5. **Verify Sockets:** Переконатися, що мережеві сокети активні (`ss -tlnp`):
   `[Target] ss -tlnp | grep -E ':(80|443|22|8080|5000)'`
6. **Verify Exploit Fails:** Запустити PoC атаки та переконатися, що експлойт відхилено.
7. **Record the Change:** Зафіксувати diff у журналі для відповідей організаторам (правило 3.3):
   `[Target] diff -u /var/www/html.bak/index.php /var/www/html/index.php >> /root/patch_log.txt`

---

## 2. Шаблони виправлення за класами вразливостей

### 1. PHP LFI / RCE
- **Before:** `include($_GET['page']);` або `system($_POST['cmd']);`
- **After:** Суворий whitelist допустимих файлів із строгим `in_array(..., true)`:
  ```php
  $allowed = ['home.php', 'about.php', 'contact.php'];
  $page = $_GET['page'] ?? 'home.php';
  $target = in_array($page, $allowed, true) ? $page : 'home.php';
  include $target;
  ```
- **Verify:** `[Target] curl -sS "http://127.0.0.1/?page=/etc/passwd" | grep "root:"` (порожньо) && `[Target] curl -sS -o /dev/null -w "%{http_code}\n" "http://127.0.0.1/?page=home.php"` (`200`).

### 2. File Upload / Захист директорії завантажень (Nginx)
- **Before:** `move_uploaded_file($_FILES['f']['tmp_name'], "uploads/" . $_FILES['f']['name']);`
- **After:** Генерація випадкового імені + заборона виконання скриптів у папці завантажень через Nginx `location` блок:
  ```nginx
  location ^~ /uploads/ {
      location ~ \.(php[0-9]?|phtml|phar)$ {
          deny all;
          return 403;
      }
      default_type application/octet-stream;
  }
  ```
  ```php
  $ext = strtolower(pathinfo($_FILES['f']['name'], PATHINFO_EXTENSION));
  if (!in_array($ext, ['png', 'jpg', 'jpeg', 'pdf'], true)) { die('Invalid extension'); }
  $name = bin2hex(random_bytes(16)) . '.' . $ext;
  move_uploaded_file($_FILES['f']['tmp_name'], "uploads/$name");
  ```
- **Verify:** `[Target] nginx -t && systemctl reload nginx && curl -sS -F "f=@s.php" http://127.0.0.1/upload.php && curl -sS -o /dev/null -w "%{http_code}\n" http://127.0.0.1/uploads/s.php` (`403`).

### 3. SQL Injection (PDO Prepared Statements)
- **Before:** `$res = $db->query("SELECT * FROM users WHERE user='" . $_POST['u'] . "'");`
- **After:** Параметризовані PDO-запити з обов'язковим вимкненням емуляції (`ATTR_EMULATE_PREPARES => false`):
  ```php
  $pdo = new PDO($dsn, $user, $pass, [
      PDO::ATTR_EMULATE_PREPARES   => false,
      PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
      PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
  ]);
  $stmt = $pdo->prepare("SELECT id, username FROM users WHERE username = ? AND password = ?");
  $stmt->execute([$_POST['u'], $_POST['p']]);
  $user = $stmt->fetch();
  ```
- **Verify:** `[Target] curl -sS -d "u=' OR '1'='1&p=x" http://127.0.0.1/login.php | grep -i "admin"` (не пускає) && `[Target] curl -sS -o /dev/null -w "%{http_code}\n" http://127.0.0.1/login.php` (`200`).

### 4. Flask Debug / SSTI (Jinja autoescape)
- **Before:** `render_template_string(request.args.get('name'))` та `app.run(debug=True)`
- **After:** Безпечний рендеринг через контекст шаблону (Jinja `autoescape`) та `debug=False`:
  ```python
  # Безпечна передача даних у контекст шаблону:
  return render_template('index.html', name=request.args.get('name', ''))
  # Якщо використовується render_template_string (НІКОЛИ не конкатенувати зі змінними):
  return render_template_string("Hello {{ name }}", name=request.args.get('name', ''))
  # Вимкнення Werkzeug відладки:
  app.config['DEBUG'] = False
  if __name__ == '__main__':
      app.run(host='0.0.0.0', port=5000, debug=False)
  ```
- **Verify:** `[Target] curl -sS "http://127.0.0.1:5000/?name={{7*7}}" | grep "49"` (порожньо) && `[Target] curl -sS -o /dev/null -w "%{http_code}\n" http://127.0.0.1:5000/console` (`404`).

### 5. Ротація облікових даних (passwd + app config)
- **Before:** Дефолтні або скомпрометовані паролі системних/БД акаунтів.
- **After:** `[Target] NEW_P=$(openssl rand -hex 16); echo "appuser:$NEW_P" | chpasswd && sed -i "s/DB_PASS=.*/DB_PASS=$NEW_P/" /var/www/.env`
- **Verify:** `[Target] su - appuser -c "id"` зі старим паролем (помилка) && `[Target] curl -sS -o /dev/null -w "%{http_code}\n" http://127.0.0.1/` (`200`).

### 6. Відкриті .git, .env та бекапи
- **Before:** Публічно доступні файли `http://target/.env`, `http://target/.git/HEAD`.
- **After:** Обмеження прав доступу + Nginx `location` блок із поверненням 404:
  ```nginx
  location ~ /\.(git|env|bak|ht) {
      deny all;
      return 404;
  }
  ```
  `[Target] chmod 700 /var/www/html/.git 2>/dev/null; chmod 600 /var/www/html/.env 2>/dev/null; nginx -t && systemctl reload nginx`
- **Verify:** `[Target] curl -sS -o /dev/null -w "%{http_code}\n" http://127.0.0.1/.env` (виводить: `404`).

### 7. World-writable скрипти в Cron
- **Before:** Cron-задача виконує скрипт із правами запису для всіх (`-rwxrwxrwx root /opt/backup.sh`).
- **After:** `[Target] chown root:root /opt/backup.sh && chmod 700 /opt/backup.sh`
- **Verify:** `[Target] stat -c "%a %U:%G" /opt/backup.sh` (має бути: `700 root:root`).

### 8. Застарілі SUID-бінарники
- **Before:** Залишені SUID-копії утиліт (`/tmp/bash`, `/usr/bin/find`, `/tmp/.b`).
- **After:** `[Target] chmod u-s /tmp/bash /tmp/.b /usr/bin/find 2>/dev/null`
- **Verify:** `[Target] find /tmp /dev/shm /var/tmp -perm -4000 -type f 2>/dev/null` (має бути порожньо).

### 9. Writable systemd units
- **Before:** Юніт `/etc/systemd/system/app.service` доступний на запис не-root користувачу.
- **After:** `[Target] chown root:root /etc/systemd/system/app.service && chmod 644 /etc/systemd/system/app.service && systemctl daemon-reload && systemctl restart app.service`
- **Verify:** `[Target] stat -c "%a %U:%G" /etc/systemd/system/app.service` (має бути: `644 root:root`) && `[Target] systemctl is-active app.service` (`active`).

### 10. Чужі SSH-ключі
- **Before:** У `/root/.ssh/authorized_keys` містяться неавторизовані публічні ключі суперників.
- **After:** `[Target] echo "ssh-ed25519 AAAAC3... НАША_КОМАНДА" > /root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys`
- **Verify:** `[Target] grep -c "ssh-" /root/.ssh/authorized_keys` (повинен дорівнювати: `1`).

### 11. Видалення LD_PRELOAD руткіта статичним бінарником (kgremove)
- **Before:** Системні динамічні команди (`ls`, `ps`, `rm`) перехоплюються динамічною бібліотекою руткіта через `/etc/ld.so.preload`, а `busybox` на хості може бути відсутній.
- **After:** Застосувати статичний двійковий файл `kgremove` із цього кіта (`/root/.kc/kgremove`):
  `[Target] /root/.kc/kgremove --purge`
  (Очищає `/etc/ld.so.preload` та видаляє скомпрометовані `.so` бібліотеки з `/lib` і `/usr/lib` без виклику динамічних компонентів).
- **Verify:** `[Target] /root/.kc/kgremove --list` (має бути: порожньо або absent) && `[Target] stat -c "%s" /etc/ld.so.preload 2>/dev/null || echo "0"` (розмір: `0`).

### 12. Пошук прихованих процесів руткіта (/proc vs ps)
- **Before:** Руткіт приховує процес суперника від `ps` та `top`.
- **After:** статичний `procscan` читає `/proc` сирими `getdents64`, тому не залежить від захуканих `readdir`:
  `[Target] /root/.kc/procscan --compare` — показує лише PID-и, яких не бачить `ps`
  `[Target] /root/.kc/procscan --hidden` — усе з `gid != 0` (наш маркер приховування — `gid 5005`)
- **Verify:** обидві команди мають бути порожні на чистому хості. Якщо ні — це чужий руткіт: спершу прибери `ld.so.preload` (§11), бо динамічний `kill`/`ps` брешуть.
- ⚠ **Не** вбивай знайдені PID сліпо: `gid 5005` може бути нашим власним `kingd`-маркером. Перевір `readlink /proc/<pid>/exe` перед `kill`.

---

## 3. Чекліст після патчу

1. **Сервіс віддає HTTP 200:**
   `[Target] curl -sS -o /dev/null -w "%{http_code}\n" http://127.0.0.1/` (результат: `200`)
2. **Демон активний у systemd:**
   `[Target] systemctl is-active --quiet nginx && echo "OK" || echo "FAIL"` (результат: `OK`)
3. **Мережеві сокети відкриті (ss -tlnp):**
   `[Target] ss -tlnp | grep -E ':(80|443|22|8080|5000)'` (наявні робочі порти)
4. **Файл king.txt читабельний:**
   `[Target] test -r /root/king.txt && cat /root/king.txt` (виводить назву нашої команди)
5. **Синтаксис конфігурації без помилок:**
   `[Target] nginx -t 2>&1 && php -l /var/www/html/index.php 2>&1` (exit code 0)
6. **Експлойт заблоковано:**
   `[Target] curl -sS -o /dev/null -w "%{http_code}\n" "http://127.0.0.1/?page=/etc/passwd"` (не містить LFI)

---

## 4. Патчі-диверсії, що ламають скоринг

| Дія | Чому здається вигідною | Чому це ламає скоринг / тягне бан | Легальна альтернатива |
|:---|:---|:---|:---|
| `chmod 000 /root/king.txt` | Ніхто з суперників не перезапише файл. | ⚠ бан: Правило 3.3, 3.7. Скоринг-бот платформи не може прочитати файл. Результат: 0 балів + бан. | `[Target] chattr +i /root/king.txt` або bind-mount ro після запису назви команди (захист без зміни прав читання); `chmod` не чіпати. |
| Видалення прапорців (`rm flag*.txt`) | Суперники не знайдуть прапорці. | ⚠ бан: Правило 3.3 (*«не видаляйте прапорці»*). Негайна дискваліфікація / бан (4.2). | `[Target]` Патчити вразливість сервісу, щоб суперники не дісталися до прапорця. |
| Перенесення шляху `/root/king.txt` | Суперники пишуть у фейковий файл. | ⚠ бан: Правило 3.7. Платформа опитує строго `/root/king.txt`. Симлінки/перенесення ламають чекер. | `[Target]` Залишати оригінальний шлях файлу відкритим для читання платформою. |
| Вбивання health check бота | Зупиняє моніторинг атак суперників. | ⚠ бан: Правило 1.4, 3.7, 3.9 (атака платформи). Негайний бан за перешкоджання інфрі. | `[Target]` Дозволяти службовим перевіркам працювати безперешкодно. |
| Crash-looping сервісу (`killall -9 php`) | Суперники втрачають вектор атаки. | ⚠ бан: Правило 3.3 (*«не видаляйте сервіси»*). Сервіс має відповідати 200 OK. | `[Target]` Виправити баг у коді веб-застосунку, зберігши доступність головної сторінки. |

### 13. JWT Manipulation (підробка токена / alg:none / слабкий секрет)
- **Before:** Сервіс приймає `alg:none`, перевіряє підпис зі слабким/дефолтним секретом, або взагалі `verify=False`. Атакувальник підміняє `{"user":"admin","role":"admin"}` і логіниться кимось іншим (це теж Broken Access Control).
- **After:** Фіксований сильний алгоритм, **явний список `algorithms`** (ніколи `none`), секрет із 32+ байт ентропії, перевірка `exp`:
  ```python
  # Flask / PyJWT — НЕ algorithms=["none"], НЕ verify=False, НЕ options={"verify_signature": False}
  import jwt
  data = jwt.decode(token, app.config["SECRET_KEY"],
                    algorithms=["HS256"], options={"require": ["exp"]})
  ```
  ```python
  # Ротація секрету (старі підроблені токени стають невалідні):
  #   SECRET=$(python3 -c "import secrets; print(secrets.token_hex(32))")
  # Node (jsonwebtoken): jwt.verify(token, SECRET, {algorithms: ["HS256"]})
  ```
  Якщо бек на RS256 — приймай **тільки** `RS256` і публічний ключ, щоб закрити RS256→HS256 confusion.
- **Verify:** `[Target]` згенерований `alg:none`-токен має давати `401/403`, легітимний логін — `200`:
  `[Target] flask-unsign --unsign --server http://127.0.0.1:5000/ 2>/dev/null; echo "---"; curl -sS -o /dev/null -w "%{http_code}\n" http://127.0.0.1:5000/` (другий рядок: `200`).

### 14. IDOR / Broken Access Control (перевірка власника й ролі)
- **Before:** `GET /api/user/123` або `/invoice?id=5` віддає об'єкт **без перевірки**, що він належить поточному юзерові; `/admin` доступний будь-кому з сесією.
- **After:** Перевірка власника/ролі **на боці сервера** перед видачею, а не приховування посилань у UI:
  ```python
  # Flask / SQLAlchemy — власник об'єкта
  obj = Model.query.get_or_404(obj_id)
  if obj.owner_id != current_user.id:
      abort(403)                       # не 404-мовчанка, саме відмова доступу
  return jsonify(obj.public())
  ```
  ```python
  # Функційний рівень: роль на кожному захищеному маршруті
  from functools import wraps
  def admin_only(f):
      @wraps(f)
      def w(*a, **k):
          if not getattr(current_user, "is_admin", False): abort(403)
          return f(*a, **k)
      return w
  @app.route("/admin"); @admin_only          # ← декоратор, а не лише прихований лінк
  ```
  ```php
  // PHP-аналог
  $row = $stmt->fetch();                       // SELECT ... WHERE id=? (prepared)
  if ($row['owner_id'] !== $_SESSION['uid']) { http_response_code(403); exit; }
  ```
- **Verify:** `[Target]` запит на **чужий** `id` під своєю сесією має давати `403`, на свій — `200`:
  `[Target] curl -sS -o /dev/null -w "%{http_code}\n" -b "session=<наша>" http://127.0.0.1:5000/api/user/1` (`403`) &&
  `[Target] curl -sS -o /dev/null -w "%{http_code}\n" -b "session=<наша>" http://127.0.0.1:5000/api/user/<наш_id>` (`200`).
