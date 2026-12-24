# rc522-c3

ESP32-C3 firmware for an RC522 / MFRC522 reader over SPI, driven from a serial
console or over BLE (phone app in `android/`). Read a card's UID, dump it, and write arbitrary bytes into MIFARE
Classic blocks or Ultralight/NTAG pages.

Wire it first: **[WIRING.md](WIRING.md)**.

## What an RC522 can and can't do

The MFRC522 is a **13.56 MHz ISO/IEC 14443-A** reader/writer. That covers:

- **MIFARE Classic** 1K / 4K / Mini — read/write 16-byte blocks (the usual blue
  fob / white card). This firmware's target.
- **MIFARE Ultralight / NTAG** — 4-byte pages (read; the component also has
  Ultralight write).
- **MIFARE Plus / DESFire** — identified, but full crypto needs more than this.
- UID read, anti-collision (several cards at once), sector auth with Key A/B.

It **cannot** do 125 kHz EM4100 fobs, NFC-B/F/V, FeliCa, peer-to-peer, or card
emulation — it is a reader only. Note the antenna is small; range is ~1–3 cm.

## BLE (phone app)

The same commands work over Bluetooth LE: the firmware advertises as
**`rc522-c3`** with the Nordic UART Service (no pairing needed).

- RX `6e400002-…` — write ASCII commands, newline-terminated (`read 1\n`)
- TX `6e400003-…` — notifications with the console output (short lines; the
  firmware chunks to the negotiated ATT MTU)

`android/` is a minimal Compose client: scan, connect, preset buttons, a
command box and the output log. It is built by CI (`.github/workflows/android.yml`)
— the APK is attached to the workflow run / release, sideload it.

Anything that can talk NUS works too (nRF Connect, Serial Bluetooth Terminal).
The link is open (no bonding): the USB console has no auth either, so BLE adds
no new exposure beyond ~10 m range.

## Build

```bash
export PATH=/usr/bin:$PATH                  # IDF venv is python 3.10; shell default is 3.14
. ~/.espressif/v5.5.4/esp-idf/export.sh
idf.py set-target esp32c3
idf.py build
idf.py -p /dev/ttyACM0 flash monitor         # C3 native USB = USB Serial/JTAG
```

`python3 test/test_line_feed.c` is a host check of the BLE line reassembler:
`gcc -Wall -Wextra -o /tmp/t test/test_line_feed.c && /tmp/t`.

The RC522 driver is the `abobija/rc522` managed component (pulled by
`idf.py reconfigure` into `managed_components/`, pinned by `dependencies.lock`).
Console is USB Serial/JTAG at 115200 — `idf.py monitor` talks to it directly.
NimBLE (BLE) is enabled in `sdkconfig.defaults`; the app image is ~570 KB and
fits the default single-app partition with ~46% free.

## Commands

Type `H`. The card-touching commands **arm** themselves and then wait for a card,
so: type command → present card → the action runs. **Remove the card before the
next command** — the card stays ACTIVE, and a fresh presentation is what
re-triggers the scan event.

| Cmd | Target | Meaning |
|---|---|---|
| *(just tap)* | any | print UID + card type |
| `read <blk>` | Classic | authenticate, read 16-byte block |
| `write <blk> <32hex>` | Classic | write 16-byte block (block 1+, not 0), verify |
| `setuid <8hex>` | Classic | set UID (block 0) on a magic/gen2 clone card |
| `readp <page>` | UL/NTAG | read 4 pages (16 bytes) from `page` |
| `writep <page> <8hex>` | UL/NTAG | write 4 bytes to one page (user pages ≥ 4) |
| `dump` | any | dump every block / page |
| `key <12hex>` | Classic | set the active Key A (default `FFFFFFFFFFFF`) |
| `H` | — | help |

Classic block map: MIFARE Classic 1K = 16 sectors × 4 blocks × 16 bytes.
**Block 0 is the UID/manufacturer block — read-only; write block 1 and up.**
Every 4th block (3, 7, 11, …) is the sector trailer holding keys + access bits.

NTAG/Ultralight pages are 4 bytes; user memory starts at page 4 (pages 0–3 are
UID, lock bits and the capability container — don't write them).

## Notes

- **Sector-trailer writes are blocked** by default
  (`CONFIG_RC522_PREVENT_SECTOR_TRAILER_WRITE=y`) — writing the trailer can brick
  a sector. To allow it: `idf.py menuconfig` → RC522 → disable the protection.
  Data blocks write freely.
- Classic cards with a non-default per-sector key need `key <12hex>` first; a
  sector that still says "auth fail" is genuinely locked with another key.
- `write`/`writep` verify by reading back; "verify MISMATCH" means the card
  acked but didn't store (access bits / locked / read-only).

## Cloning a card / changing the UID

Only a **UID-writable "magic" clone card (gen2)** can take a new serial; a real
MIFARE Classic's block 0 is OTP and the write NAKs. On a gen2 card:

1. `dump` the **source** card, note blocks 1..63.
2. Present the blank magic card, run `setuid e54562f4` (BCC is computed for you;
   writes `e5 45 62 f4 36 08 04 00 62 63 64 65 66 67 68 69` to block 0),
   then `write <blk> <32hex>` each data block from the dump.
3. `dump` the clone to verify.

If `setuid` reports "not UID-writable", the card is genuine or gen1a magic —
gen1a needs a backdoor unlock this firmware doesn't do (use a Proxmark or a
gen2/CUID card). Sector trailers are still protected by
`CONFIG_RC522_PREVENT_SECTOR_TRAILER_WRITE`; for a clone whose keys differ from
default you must also copy the trailers (disable that option).
