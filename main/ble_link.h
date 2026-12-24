/* BLE serial link: Nordic UART Service (RX write / TX notify) over NimBLE. */
#pragma once
#include <stddef.h>

/* Start BLE; every received line is handed to on_cmd (a NUL-terminated,
 * newline-stripped string, valid only for the duration of the call). */
void ble_link_start(void (*on_cmd)(char *line));

/* Send bytes to the connected peer (no-op when nobody is subscribed). */
void ble_link_emit(const char *s, size_t n);
