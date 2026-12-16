# 🔬 REVERSING / PWN

## Першим — тріаж бінарника солвером набору

```bash
ctf ./binary                      # → binprof.py (ELF/PE, checksec, секції, дизасм)
python3 $KIT/tools/binprof.py ./binary --disasm 40
python3 $KIT/tools/sast.py ./src --min medium   # свій код перед Attack/Defense
```

## Інструменти (локально)

| Інструмент | Для чого |
|---|---|
| **Ghidra** | безкоштовний декомпілятор (найзручніше для логіки) |
| **radare2 / Cutter** | аналіз і дизасемблювання |
| **gdb + pwndbg (або GEF)** | відлагодження й pwn |
| **pwntools** | писати експлойти (скелет — `pwn_template.py`) |
| **checksec** | захисти бінарника (NX, PIE, canary, RELRO) |
| **ropper / ROPgadget** | гаджети для ROP |
| **ltrace / strace** | трасування викликів |
| **angr** | символьне виконання |
| **dnSpy / ILSpy** | .NET |
| **jadx / apktool** | Android (APK) |
| **scapy, pymodbus** | розбір протоколів (зокрема Modbus/DNP3) |

## Pwn — типовий старт

```bash
file ./chall; checksec ./chall
# логіка:
ghidra   # або r2 -AA ./chall ; afl ; pdf @ main
# експлойт:
#   скелет pwn_template.py з набору → під'єднати pwntools:
#   from pwn import *; p = process('./chall')  (або remote(HOST,PORT))
ROPgadget --binary ./chall | grep ': pop rdi'
```

## Сайти

- **HackTricks → Reversing / Pwn** **(онлайн)** — техніки.
- **Decompiler Explorer** — dogbolt.org **(онлайн)** — кілька декомпіляторів одразу.
- **GTFOBins** **(онлайн)** — для privesc після доступу.
