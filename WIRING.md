# WIRING

RC522 module (the common 8-pin board) to ESP32-C3. **3.3 V logic — never feed 5 V
into the signal pins.** Most modules have a 3.3 V regulator, so VCC can be 3.3 V.

| RC522 pin | ESP32-C3 |
|-----------|----------|
| 3.3V / VCC | 3V3 |
| GND | GND |
| SDA (= NSS / CS) | GPIO7 |
| SCK | GPIO4 |
| MOSI | GPIO6 |
| MISO | GPIO5 |
| RST (NRSTPD) | GPIO10 |
| IRQ | not used |

Pins 4–7 are the C3's JTAG pins; they work fine as normal GPIO/SPI once the
built-in USB-JTAG is not in use (it isn't here). If you leave `RST` unconnected,
set `DEV_RST` to `-1` in `main/main.c` and the driver will soft-reset instead.

> On some C3 SuperMini boards GPIO5/MISO is marginal. If reads are flaky, move
> MISO to another free GPIO (e.g. 3) and update `BUS_MISO`.
