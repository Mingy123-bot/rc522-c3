# rc522-c3

ESP32-C3 firmware for an RC522 / MFRC522 reader over SPI, driven from a serial
console. Read a card's UID, dump it, and write arbitrary bytes into MIFARE
Classic blocks.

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

## Build

```bash
export PATH=/usr/bin:$PATH                  # IDF venv is python 3.10; shell default is 3.14
. ~/.espressif/v5.5.4/esp-idf/export.sh
idf.py set-target esp32c3
idf.py build
idf.py -p /dev/ttyACM0 flash monitor         # C3 native USB = USB Serial/JTAG
```

The RC522 driver is the `abobija/rc522` managed component (pulled by
`idf.py reconfigure` into `managed_components/`, pinned by `dependencies.lock`).
Console is USB Serial/JTAG at 115200 — `idf.py monitor` talks to it directly.

## Commands

Type `H`. The card-touching commands **arm** themselves and then wait for a card,
so: type command → present card → the action runs. **Remove the card before the
next command** — the card stays ACTIVE, and a fresh presentation is what
re-triggers the scan event.

| Cmd | Meaning |
|---|---|
| *(just tap)* | print UID + card type |
| `read <blk>` | authenticate, read block, print 16 bytes |
| `write <blk> <32hex>` | authenticate, write 16 bytes, read back and verify |
| `dump` | authenticate per sector, dump every block readable with the key |
| `key <12hex>` | set the active Key A (default `FFFFFFFFFFFF`) |
| `H` | help |

Block map: MIFARE Classic 1K = 16 sectors × 4 blocks × 16 bytes. Block 0 is the
UID/manufacturer block (read-only). Every 4th block (3, 7, 11, …) is the sector
trailer holding the keys + access bits.

## Notes

- **Sector-trailer writes are blocked** by default
  (`CONFIG_RC522_PREVENT_SECTOR_TRAILER_WRITE=y`) — writing the trailer can brick
  a sector. To allow it: `idf.py menuconfig` → RC522 → disable the protection.
  Data blocks write freely.
- Cards with a non-default key need `key <12hex>` first.
- `write` verifies by reading the block back; "verify MISMATCH" means the card
  accepted the ACK but didn't store it (access bits / read-only).
