```markdown
# Wi-Fi Management Frame Parser + Fuzz Hardening (C, libFuzzer, ASAN/UBSAN)

This project builds a **defensive C parser** for **802.11 management frames** (beacon/probe/auth/deauth/assoc/reassoc) and hardens it using **coverage-guided fuzzing** with **libFuzzer + AddressSanitizer + UndefinedBehaviorSanitizer**.

It starts from **real frames extracted from PCAP captures** (seed corpus), then lets libFuzzer mutate those frames to aggressively explore malformed / truncated / corrupted edge cases—proving the parser remains **memory-safe** and **crash-free** under hostile input.

---

## Why this matters (non-Wi-Fi explanation)

Wi-Fi devices continuously receive packets from unknown devices in the environment. Those packets are just bytes. If parsing code trusts packet lengths or formats, a single malformed packet can cause:
- crashes (reliability issue),
- memory corruption (security issue).

This project demonstrates “firmware-grade” parsing discipline:
- treat input as untrusted,
- validate lengths before every read,
- avoid unsafe struct-casting,
- fuzz under sanitizers to catch bugs early.

---

## What this project does

### 1) Input: real PCAP → frame bytes → `.bin` seeds
You extract raw 802.11 frames from PCAP/PCAPNG (monitor-mode captures usually include Radiotap).
Each frame is stored as an individual `.bin` file in `seeds/`.

### 2) Parser: classify + safely decode
For each input frame:
1. **Radiotap detection + sanity** (if present)
   - validates minimal Radiotap header correctness (version/pad/length/present-bitmap)
   - extracts **RSSI** and **legacy rate** (best-effort) from Radiotap (if present)
   - strips Radiotap to reach the 802.11 header

2. **802.11 Management frame parsing**
   - reads Frame Control, checks **type = management**
   - dispatches on **subtype** (Beacon/Probe/Auth/Deauth/Assoc/Reassoc/etc.)
   - uses subtype-specific **fixed parameter length** rules
   - locates IE blob

3. **IE parsing engine (TLV)**
   - parses Information Elements safely: `[id][len][value...]`
   - strict bounds checks: never read beyond buffer
   - tracks:
     - `ie_count`, `unknown_ie_count`, `malformed_ie_count`
   - extracts/detects:
     - SSID (ID 0)
     - RSN (ID 48) with **nested validation**
     - HT/VHT capability presence
     - Extension IE (ID 255) (HE/11ax hook)

### 3) Fuzzing: prove robustness
libFuzzer repeatedly calls the parser with:
- your **real seeds** (valid-ish inputs),
- and **mutations** of those seeds (corrupted lengths, truncated fields, nested-count mismatches, etc.)

With ASAN/UBSAN enabled, fuzzing proves:
- no out-of-bounds reads/writes,
- no undefined behavior,
- no infinite loops or hangs,
- graceful returns on malformed/truncated frames.

---

## Repository layout (typical)

```

inc/
wifi_mgmt_parser.h

src/
wifi_mgmt_parser.c      # radiotap strip/extract + mgmt parsing
wifi_ie_parser.c        # TLV IE parser + RSN deep parse + extension IE

fuzz/
fuzz_mgmt.c             # libFuzzer harness (LLVMFuzzerTestOneInput)

main/
parse_one.c             # CLI: parse a single .bin and print results

seeds/
*.bin                   # extracted frames (seed corpus)

````

---

## Build (WSL / Linux)

### Requirements
- clang (with libFuzzer support)
- Make

### Build targets
```bash
make clean
make fuzz_mgmt
make parse_one
````

---

## Run: fuzzing

### Basic fuzz run

```bash
./fuzz_mgmt seeds/ -runs=20000
```

### Interpreting libFuzzer output (what to look at)

* `files: ####`
  How many seed files exist in `seeds/`.

* `cov: ###` (coverage)
  Roughly how many code edges/blocks are being exercised. When you add features, `cov` should increase (proof your new code is executed).

* `ft: ###` (features)
  A heuristic measure of “interesting behaviors” (comparisons/branches). Often grows as deeper parsing happens.

* `corp: N/XYZb`
  libFuzzer keeps a **minimized corpus** of only the most useful inputs (not all seeds). This is good: faster regression fuzzing.

* `NEW`
  Found an input that increased coverage/features.

* `REDUCE`
  Found a smaller input that achieves the same coverage → better minimal repros.

* `DONE`
  Completed the requested number of executions. If no crash occurs under ASAN/UBSAN, that’s a strong robustness signal.

### Optional: use the recommended dictionary

If libFuzzer prints a “Recommended dictionary”, save it in `dict.txt` and run:

```bash
./fuzz_mgmt seeds/ -dict=dict.txt -runs=50000
```

---

## Run: parse one frame (human-readable demo)

`parse_one` reads a single `.bin`, runs the parser, and prints extracted metadata.

```bash
./parse_one seeds/mgmt_00000.bin
```

Example output (format may vary depending on the frame):

```
file: seeds/mgmt_00000.bin
size: 312 bytes
status: OK
radiotap: yes (len=24)
mgmt_subtype: 8 (Beacon)
ssid: "MyWiFi" (len=6)
flags: SSID RSN VHT HE RSSI RATE
ie_count: 18  unknown_ie: 5  malformed_ie: 0
rsn: version=1 pairwise_count=1 akm_count=1
rssi_dbm: -58 dBm
rate: 12 (500kbps units) => 6.0 Mbps
```

---

## How to generate seeds from a PCAP (typical approach)

If you have `tshark` available, you can extract raw bytes per frame:

1. Extract `frame.raw` (hex) lines:

```bash
tshark -r capture.pcapng -T fields -e frame.raw > frames.txt
```

2. Convert each hex line to `.bin` file (one frame per file).
   You can use a small script for this step (any language). The important point is:

* one `.bin` = one captured frame (often includes Radiotap in monitor mode)

Place output files under:

```
seeds/
  mgmt_00000.bin
  mgmt_00001.bin
  ...
```

---

## “Thinking pattern” (engineering choices)

### Defensive parsing rules used here

* **Cursor + remaining length** pattern everywhere (`p` + `rem`)
* **No struct casting** on raw bytes (avoids alignment/packing issues)
* **No dynamic allocation** in the parsing hot path
* **Graceful failure** on malformed/truncated inputs (never crash)
* **Small feature increments**: add feature → fuzz again → confirm coverage grows without crashes

### Why mutate real frames?

Real frames get you into deep parsing quickly (SSID/RSN/HT/VHT/Ext IE paths).
Mutations stress the exact bug classes that break real firmware/driver parsers:

* wrong length fields,
* truncated payloads,
* nested count/array mismatches (RSN),
* random bytes that “almost” look valid.

If your parser survives that under ASAN/UBSAN, it’s strong evidence of robustness.

---

## Current feature set

### Management subtypes supported (minimum set)

* Beacon, Probe Request/Response
* Assoc/Reassoc Request/Response
* Authentication
* Deauthentication / Disassociation

### IE support

* SSID (ID 0) extraction
* RSN (ID 48) nested validation + counts
* HT/VHT detection
* Extension IE (ID 255) hook (HE/11ax-awareness)

### Radiotap support (minimal)

* Radiotap sanity validation to reduce false positives
* RSSI (dBm antenna signal) extraction (if present)
* Legacy rate extraction (if present)

---

## Next steps (optional enhancements)

* Tighten Extension IE classification using exact ext IDs (HE Capabilities/Operation)
* Add Radiotap MCS/VHT/HE field extraction (if your capture device provides it)
* Add a “health monitor” mode that aggregates RSSI/rate stats per SSID/BSSID over a capture
* Add CI job: run fuzz regression for a fixed number of iterations on every change

---

## License

Personal project / educational use. (Add license text here if you want to open-source it.)

```
::contentReference[oaicite:0]{index=0}
```
