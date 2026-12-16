#!/usr/bin/env python3
"""server.py — локальний веб-інтерфейс Jeopardy-довідника. Лише стандартна бібліотека.

    python3 web/server.py                 # 127.0.0.1:8777, друкує URL із токеном
    python3 web/server.py --port 9000
    python3 web/server.py --bind 0.0.0.0  # поділитися з командою по VPN (свідомо!)

Вкладки:
  * Connect  — вводиш IP/user/pass → скан портів + перевірка WinRM/SSH/RDP → вердикт,
               готова команда і кнопка «відкрити шел у терміналі».
  * Solvers  — кидаєш файл → викликає ../scripts/ctf (він диспетчить солвери набору).
  * Cheats   — довідники репо (INDEX.md, jeopardy/*.md).

Безпека:
  * слухає 127.0.0.1, якщо не попросити інакше; завжди вимагає токен із надрукованого URL;
  * інструменти — з фіксованого whitelist, аргументи — список, НІКОЛИ не shell-рядок;
  * пароль для ssh передається через env (SSHPASS), не в argv; для nxc/evil-winrm argv неминучий
    (видно в `ps` на ЦІЙ машині — це локальний інструмент, креди нікуди не йдуть за межі хоста);
  * усе — для твоїх власних CTF-цілей; жодні дані не залишають машину.

Середовище: Arch Linux (не Kali). xfreerdp тут — xfreerdp3.
"""
import argparse
import html
import json
import os
import re
import secrets
import shlex
import shutil
import socket
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parent
CTF = REPO / "scripts" / "ctf"

PORTS = {22: "ssh", 445: "smb", 3389: "rdp", 5985: "winrm", 5986: "winrm-tls"}
HOST_RE = re.compile(r"^[A-Za-z0-9.\-]{1,255}$")          # IP або hostname, нічого зайвого
CHECK_TIMEOUT = 12
UPLOAD_CAP = 64 * 1024 * 1024

TOKEN = secrets.token_urlsafe(16)


# ---------- детекція інструментів -------------------------------------------
def which_any(*names):
    for n in names:
        p = shutil.which(n)
        if p:
            return n
    return None

def tools_status():
    return {
        "nxc": which_any("netexec", "nxc", "crackmapexec"),
        "evil-winrm": which_any("evil-winrm"),
        "sshpass": which_any("sshpass"),
        "ssh": which_any("ssh"),
        "xfreerdp": which_any("xfreerdp3", "xfreerdp"),
        "nmap": which_any("nmap"),
    }

# як запускати термінал-емулятор: (бінар, префікс-аргументи до команди)
TERMINALS = [
    ("alacritty", ["-e"]),
    ("kitty", []),
    ("gnome-terminal", ["--"]),
    ("konsole", ["-e"]),
    ("qterminal", ["-e"]),
    ("xfce4-terminal", ["-x"]),
    ("xterm", ["-e"]),
    ("x-terminal-emulator", ["-e"]),
]

def find_terminal():
    for binary, prefix in TERMINALS:
        if shutil.which(binary):
            return [binary] + prefix
    return None


# ---------- перевірки цілі --------------------------------------------------
def scan_ports(host):
    result = {}
    def probe(port):
        try:
            with socket.create_connection((host, port), timeout=4):
                result[port] = True
        except OSError:
            result[port] = False
    threads = [threading.Thread(target=probe, args=(p,)) for p in PORTS]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return result

def run(cmd, env=None, timeout=CHECK_TIMEOUT):
    """Запустити команду-список. Повертає (rc, output). НІКОЛИ shell=True."""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           env=env, errors="replace")
        return p.returncode, (p.stdout + p.stderr)
    except subprocess.TimeoutExpired:
        return 124, "(timeout)"
    except FileNotFoundError:
        return 127, "(tool not found)"

def nxc_check(proto, tools, host, user, pw, nthash):
    """proto ∈ {winrm, ssh, rdp}. Повертає dict зі статусом."""
    nxc = tools["nxc"]
    if not nxc:
        return {"state": "unknown", "why": "no netexec/nxc — can't verify creds"}
    cmd = [nxc, proto, host, "-u", user]
    if nthash:
        cmd += ["-H", nthash]
    else:
        cmd += ["-p", pw]
    rc, out = run(cmd)
    pwned = "Pwn3d!" in out or "(Pwn3d" in out
    ok = "[+]" in out
    if ok:
        return {"state": "ok", "admin": pwned, "why": "creds valid" + (" (admin!)" if pwned else "")}
    if "[-]" in out:
        return {"state": "bad", "why": "creds rejected"}
    return {"state": "unknown", "why": "unclear nxc response", "raw": out[-400:]}

def ssh_check(tools, host, user, pw):
    """Перевірка SSH-кредів без nxc: через sshpass (пароль у env, не в argv)."""
    if not (tools["sshpass"] and tools["ssh"]):
        return {"state": "unknown", "why": "no sshpass — can't verify SSH password"}
    env = dict(os.environ, SSHPASS=pw)
    cmd = [tools["sshpass"], "-e", tools["ssh"],
           "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
           "-o", "ConnectTimeout=6", "-o", "NumberOfPasswordPrompts=1",
           f"{user}@{host}", "whoami"]
    rc, out = run(cmd, env=env)
    if rc == 0:
        return {"state": "ok", "why": "SSH login works"}
    return {"state": "bad", "why": "SSH login failed", "raw": out[-300:]}


def build_commands(host, user, pw, nthash, tools):
    """Готові команди для шелу під кожен метод (для показу й для /api/shell)."""
    xfreerdp = tools["xfreerdp"] or "xfreerdp3"
    cmds = {}
    if tools["evil-winrm"]:
        c = ["evil-winrm", "-i", host, "-u", user]
        c += (["-H", nthash] if nthash else ["-p", pw])
        cmds["winrm"] = c
    if tools["sshpass"] and not nthash:
        cmds["ssh"] = ["sshpass", "-e", "ssh", "-o", "StrictHostKeyChecking=no",
                       f"{user}@{host}"]          # SSHPASS підставляє термінал-обгортка
    elif tools["ssh"]:
        cmds["ssh"] = ["ssh", "-o", "StrictHostKeyChecking=no", f"{user}@{host}"]
    rdp = [xfreerdp, f"/v:{host}", f"/u:{user}", "/cert:ignore", "/network:modem",
           "-wallpaper", "-themes", "/bpp:16", "/dynamic-resolution", "+clipboard"]
    rdp += ([f"/pth:{nthash}"] if nthash else [f"/p:{pw}"])
    cmds["rdp"] = rdp
    return cmds


def do_check(data):
    host = (data.get("ip") or "").strip()
    user = (data.get("user") or "").strip()
    pw = data.get("password") or ""
    nthash = (data.get("nthash") or "").strip()
    if not HOST_RE.match(host):
        return {"error": "invalid IP/host"}
    tools = tools_status()
    ports = scan_ports(host)
    auth = {}
    if user and (pw or nthash):
        if ports.get(5985) or ports.get(5986):
            auth["winrm"] = nxc_check("winrm", tools, host, user, pw, nthash)
        if ports.get(22):
            a = nxc_check("ssh", tools, host, user, pw, nthash) if tools["nxc"] \
                else ssh_check(tools, host, user, pw)
            auth["ssh"] = a
        if ports.get(3389):
            auth["rdp"] = nxc_check("rdp", tools, host, user, pw, nthash)
    cmds = build_commands(host, user, pw, nthash, tools)

    # вердикт: порядок переваги winrm > ssh > rdp
    verdict, rec = [], None
    def openp(name, port): return ports.get(port)
    if auth.get("winrm", {}).get("state") == "ok":
        rec = "winrm"; verdict.append("✅ WinRM: creds valid — many sessions, recommended.")
    elif openp("winrm", 5985) and auth.get("winrm", {}).get("state") == "bad":
        verdict.append("⚠ WinRM(5985) open, but creds rejected.")
    if auth.get("ssh", {}).get("state") == "ok":
        rec = rec or "ssh"; verdict.append("✅ SSH: login works — also many sessions.")
    elif openp("ssh", 22) and auth.get("ssh", {}).get("state") == "bad":
        verdict.append("⚠ SSH(22) open, creds rejected.")
    if rec is None and openp("rdp", 3389):
        rec = "rdp"; verdict.append("➜ Only RDP(3389) left — but that's ONE session for everyone (Windows limit).")
    if not any(ports.values()):
        verdict.append("❌ None of ports 22/445/3389/5985/5986 are open. Check IP/VPN.")
    for proto in ("winrm", "ssh", "rdp"):
        a = auth.get(proto)
        if a and a["state"] == "unknown":
            verdict.append(f"ℹ {proto.upper()}: {a['why']}.")

    missing = [k for k in ("nxc", "evil-winrm", "sshpass") if not tools[k]]
    return {
        "host": host,
        "ports": {f"{p} ({PORTS[p]})": ports.get(p, False) for p in PORTS},
        "auth": auth,
        "verdict": verdict,
        "recommended": rec,
        "commands": {k: " ".join(shlex.quote(a) for a in v) for k, v in cmds.items()},
        "missing_tools": missing,
        "tools": {k: bool(v) for k, v in tools.items()},
    }


def do_shell(data):
    """Відкрити шел у новому вікні терміналу."""
    method = data.get("method")
    host = (data.get("ip") or "").strip()
    user = (data.get("user") or "").strip()
    pw = data.get("password") or ""
    nthash = (data.get("nthash") or "").strip()
    if not HOST_RE.match(host):
        return {"error": "некоректний IP/host"}
    tools = tools_status()
    cmds = build_commands(host, user, pw, nthash, tools)
    cmd = cmds.get(method)
    if not cmd:
        return {"error": f"no command for method '{method}'"}
    # перевірити, що бінар існує
    if not shutil.which(cmd[0]):
        return {"error": f"not installed: {cmd[0]}. Install it or copy the command manually."}
    term = find_terminal()
    if not term:
        return {"error": "no terminal emulator found (alacritty/kitty/…). Copy the command manually."}
    if not os.environ.get("DISPLAY") and not os.environ.get("WAYLAND_DISPLAY"):
        return {"error": "no graphical session ($DISPLAY/$WAYLAND_DISPLAY). Copy the command manually."}
    inner = " ".join(shlex.quote(a) for a in cmd)
    # ssh через sshpass потребує SSHPASS у env запущеного терміналу
    env = dict(os.environ)
    if method == "ssh" and tools["sshpass"] and not nthash:
        env["SSHPASS"] = pw
    wrapped = term + ["bash", "-lc", inner + '; echo; echo "[сесія завершена]"; exec bash']
    try:
        subprocess.Popen(wrapped, env=env, start_new_session=True,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception as e:  # гучно, не тихо
        return {"error": f"failed to launch terminal: {e}"}
    return {"ok": True, "launched": cmd[0], "terminal": term[0]}


def do_solve(filename, blob):
    """Зберегти аплоуд у temp і прогнати через ../scripts/ctf (він кличе солвери)."""
    if not CTF.exists():
        return {"error": f"missing {CTF}"}
    d = tempfile.mkdtemp(prefix="jeopardy_")
    safe = os.path.basename(filename) or "artifact"
    path = os.path.join(d, safe)
    with open(path, "wb") as f:
        f.write(blob)
    try:
        p = subprocess.run(["bash", str(CTF), path], capture_output=True, text=True,
                          timeout=180, errors="replace")
        out = p.stdout + p.stderr
    except subprocess.TimeoutExpired:
        out = "(timeout 180s)"
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return {"ok": True, "output": out}


# ---------- HTTP ------------------------------------------------------------
class Handler(BaseHTTPRequestHandler):
    def _auth_ok(self):
        from urllib.parse import urlparse, parse_qs
        q = parse_qs(urlparse(self.path).query)
        if q.get("token", [""])[0] == TOKEN:
            return True
        if self.headers.get("X-Token") == TOKEN:
            return True
        return False

    def _send(self, code, body, ctype="application/json"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False)
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype + ("; charset=utf-8" if "json" in ctype or "html" in ctype or "text" in ctype else ""))
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass  # тихий лог (без паролів у консолі)

    def do_GET(self):
        from urllib.parse import urlparse, parse_qs
        path = urlparse(self.path).path
        if path == "/":
            if not self._auth_ok():
                return self._send(403, "<h1>403</h1>Open the URL with the token printed in the terminal.", "text/html")
            return self._send(200, (ROOT / "index.html").read_text(encoding="utf-8")
                              .replace("__TOKEN__", TOKEN), "text/html")
        if not self._auth_ok():
            return self._send(403, {"error": "bad token"})
        if path == "/api/tools":
            return self._send(200, {k: bool(v) for k, v in tools_status().items()})
        if path == "/api/cheats":
            q = parse_qs(urlparse(self.path).query)
            name = q.get("file", ["INDEX.md"])[0]
            target = (REPO / name).resolve()
            # не випускати за межі репо
            if REPO not in target.parents and target != REPO:
                return self._send(400, {"error": "bad path"})
            if not target.exists():
                return self._send(404, {"error": "no file"})
            return self._send(200, {"name": name, "text": target.read_text(encoding="utf-8")})
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        from urllib.parse import urlparse
        path = urlparse(self.path).path
        if not self._auth_ok():
            return self._send(403, {"error": "bad token"})
        length = int(self.headers.get("Content-Length") or 0)
        if length > UPLOAD_CAP:
            return self._send(413, {"error": "too big"})
        raw = self.rfile.read(length) if length else b""
        if path == "/api/solve":
            fname = self.headers.get("X-Filename", "artifact")
            return self._send(200, do_solve(fname, raw))
        try:
            data = json.loads(raw.decode("utf-8") or "{}")
        except Exception:
            return self._send(400, {"error": "bad json"})
        if path == "/api/check":
            return self._send(200, do_check(data))
        if path == "/api/shell":
            return self._send(200, do_shell(data))
        return self._send(404, {"error": "not found"})


def main():
    ap = argparse.ArgumentParser(description="Jeopardy local web UI")
    ap.add_argument("--port", type=int, default=8777)
    ap.add_argument("--bind", default="127.0.0.1")
    args = ap.parse_args()
    if not (ROOT / "index.html").exists():
        raise SystemExit(f"missing {ROOT/'index.html'}")
    srv = ThreadingHTTPServer((args.bind, args.port), Handler)
    url = f"http://{args.bind if args.bind != '0.0.0.0' else '<твій-IP>'}:{args.port}/?token={TOKEN}"
    print("Jeopardy web UI")
    print(f"  open:  {url}")
    if args.bind == "0.0.0.0":
        print("  (0.0.0.0 — reachable by your team over the network; token required)")
    print("  Ctrl+C to stop")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")


if __name__ == "__main__":
    main()
