# This script reads ./Wifi_fuzz_ie/test_file.txt, 
# reconstructs each packet by concatenating the hex byte columns, and writes .bin files

import re
import binascii
from pathlib import Path

# input: tshark -x output file
inp = Path("../test_file.txt")     # <-- IMPORTANT: relative to scripts/
out = Path("../seeds")             # write seeds next to scripts/
out.mkdir(exist_ok=True)

# Matches: "0000  00 11 22 ... "
hex_line = re.compile(r"^[0-9a-fA-F]{4}\s+((?:[0-9a-fA-F]{2}\s+)+)")

pkts_hex = []
cur = []

with inp.open("r", encoding="utf-8", errors="ignore") as f:
    for line in f:
        m = hex_line.match(line)
        if m:
            cur.append(m.group(1))
        else:
            # blank line separates packets in tshark -x output
            if cur and line.strip() == "":
                pkts_hex.append("".join(cur).replace(" ", ""))
                cur = []

# flush last packet if file doesn't end in blank line
if cur:
    pkts_hex.append("".join(cur).replace(" ", ""))

written = 0
for i, hx in enumerate(pkts_hex):
    try:
        b = binascii.unhexlify(hx)
    except Exception:
        continue
    (out / f"mgmt_{i:05d}.bin").write_bytes(b)
    written += 1

print("Input:", inp.resolve())
print("Parsed packets:", len(pkts_hex))
print("Wrote seeds:", written)
print("Output dir:", out.resolve())
