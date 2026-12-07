/*
 * RC522 / MFRC522 card tool for ESP32-C3 (ESP-IDF).
 *
 * Reads and writes arbitrary MIFARE Classic blocks over the serial console.
 * The rc522 component (abobija/rc522) runs its own polling task; a scan fires
 * the ACTIVE event once per card presentation, so the workflow is:
 *
 *     type a command  ->  present the card  ->  it acts  ->  remove card
 *
 * (You remove it because the card stays ACTIVE, as the component expects; a
 *  new command needs a fresh presentation to re-trigger the event.)
 *
 * Console: USB Serial/JTAG (the C3's native USB port), 115200. Type H.
 * Wiring: see WIRING.md.
 */
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <freertos/FreeRTOS.h>
#include <freertos/queue.h>
#include <freertos/task.h>

#include "rc522.h"
#include "driver/rc522_spi.h"
#include "picc/rc522_mifare.h"

/* ---- wiring (see WIRING.md) ------------------------------------------- */
#define BUS_SCLK 4
#define BUS_MISO 5
#define BUS_MOSI 6
#define DEV_CS   7   /* "SDA" / NSS on the module */
#define DEV_RST  10  /* NRSTPD; use -1 if you don't wire it (soft reset) */

static rc522_spi_config_t spi_conf = {
    .host_id = SPI2_HOST,
    .bus_config = &(spi_bus_config_t){
        .miso_io_num = BUS_MISO,
        .mosi_io_num = BUS_MOSI,
        .sclk_io_num = BUS_SCLK,
        .quadwp_io_num = -1,
        .quadhd_io_num = -1,
    },
    .dev_config = {
        .spics_io_num = DEV_CS,
        .clock_speed_hz = 4000000,
        .queue_size = 3,
    },
    .rst_io_num = DEV_RST,
};

static rc522_driver_handle_t driver;
static rc522_handle_t scanner;
static QueueHandle_t cmd_q;

static rc522_mifare_key_t g_key = {
    .type = RC522_MIFARE_KEY_A,
    .value = { RC522_MIFARE_KEY_VALUE_DEFAULT },   /* FFFFFFFFFFFF */
};

/* A command waiting for a card. */
typedef enum { CMD_NONE = 0, CMD_READ, CMD_WRITE, CMD_DUMP } op_t;
typedef struct
{
    op_t op;
    uint8_t block;
    uint8_t data[RC522_MIFARE_BLOCK_SIZE];
} cmd_t;

/* ---- hex helpers ------------------------------------------------------ */
static void hexline(const uint8_t *b, int n)
{
    for (int i = 0; i < n; i++) printf("%02x ", b[i]);
    printf("\n");
}

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Parse exactly `want` bytes of hex. Returns 1 on success. */
static int parse_hex(const char *s, uint8_t *out, int want)
{
    for (int i = 0; i < want; i++) {
        int hi = hexval(s[0]), lo = hexval(s[1]);
        if (hi < 0 || lo < 0) return 0;
        out[i] = (uint8_t)((hi << 4) | lo);
        s += 2;
    }
    return *s == '\0';
}

/* ---- card operations (run inside the RC522 task's ACTIVE event) ------- */
static void print_uid(const rc522_picc_t *p)
{
    for (uint8_t i = 0; i < p->uid.length; i++) printf("%02x", p->uid.value[i]);
}

static void do_read(rc522_picc_t *p, uint8_t block)
{
    uint8_t buf[RC522_MIFARE_BLOCK_SIZE];
    esp_err_t e = rc522_mifare_auth(scanner, p, block, &g_key);
    if (e != ESP_OK) { printf("auth fail (0x%x)\n", e); return; }
    e = rc522_mifare_read(scanner, p, block, buf);
    if (e != ESP_OK) { printf("read fail (0x%x)\n", e); return; }
    printf("blk %3u: ", block);
    hexline(buf, sizeof(buf));
}

static void do_write(rc522_picc_t *p, uint8_t block, const uint8_t *data)
{
    if (block == 0) printf("warn: block 0 is the UID/manufacturer block, normally read-only\n");
    if (block % 4 == 3)
        printf("warn: sector trailer; blocked by CONFIG_RC522_PREVENT_SECTOR_TRAILER_WRITE\n");

    esp_err_t e = rc522_mifare_auth(scanner, p, block, &g_key);
    if (e != ESP_OK) { printf("auth fail (0x%x)\n", e); return; }

    e = rc522_mifare_write(scanner, p, block, data);
    if (e != ESP_OK) { printf("write fail (0x%x)\n", e); return; }

    uint8_t rb[RC522_MIFARE_BLOCK_SIZE];
    if (rc522_mifare_read(scanner, p, block, rb) == ESP_OK && memcmp(rb, data, sizeof(rb)) == 0) {
        printf("blk %3u written, verified: ", block);
        hexline(data, sizeof(rb));
    }
    else {
        printf("blk %3u write acked but verify MISMATCH\n", block);
    }
}

static void do_dump(rc522_picc_t *p)
{
    rc522_mifare_desc_t d;
    esp_err_t e = rc522_mifare_get_desc(p, &d);
    if (e != ESP_OK) { printf("not a MIFARE Classic card\n"); return; }

    printf("%u sectors:\n", d.number_of_sectors);
    for (uint8_t s = 0; s < d.number_of_sectors; s++) {
        rc522_mifare_sector_desc_t sd;
        if (rc522_mifare_get_sector_desc(s, &sd) != ESP_OK) continue;

        if (rc522_mifare_auth_sector(scanner, p, &sd, &g_key) != ESP_OK) {
            printf("-- sector %2u: auth fail\n", s);
            continue;
        }
        for (uint8_t b = 0; b < sd.number_of_blocks; b++) {
            uint8_t addr = sd.block_0_address + b, buf[RC522_MIFARE_BLOCK_SIZE];
            if (rc522_mifare_read(scanner, p, addr, buf) == ESP_OK) {
                printf("%3u: ", addr);
                hexline(buf, sizeof(buf));
            }
            else {
                printf("%3u: read err\n", addr);
            }
        }
        rc522_mifare_deauth(scanner, p);
    }
}

static void on_picc_state_changed(void *arg, esp_event_base_t base, int32_t event_id, void *data)
{
    (void)arg;
    (void)base;
    (void)event_id;

    rc522_picc_state_changed_event_t *ev = (rc522_picc_state_changed_event_t *)data;
    rc522_picc_t *p = ev->picc;
    if (p->state != RC522_PICC_STATE_ACTIVE) return;

    printf("\ncard ");
    print_uid(p);
    printf("  %s\n", rc522_picc_type_name(p->type));
    fflush(stdout);

    cmd_t c;
    if (xQueueReceive(cmd_q, &c, 0) != pdTRUE) return;   /* no command armed: just report */

    switch (c.op) {
    case CMD_READ: do_read(p, c.block); break;
    case CMD_WRITE: do_write(p, c.block, c.data); break;
    case CMD_DUMP: do_dump(p); break;
    default: break;
    }
    rc522_mifare_deauth(scanner, p);
    fflush(stdout);
}

/* ---- console ---------------------------------------------------------- */
static const char HELP[] =
    "RC522 / MIFARE Classic card tool\n"
    "  Tap a card any time to print its UID + type.\n"
    "  Commands that touch the card arm themselves; then present the card.\n"
    "  read <blk>            read block (0-63 on 1K) and print 16 bytes\n"
    "  write <blk> <32hex>   write 16 bytes to block, then verify\n"
    "  dump                  dump every block readable with the current key\n"
    "  key <12hex>           set active Key A (default FFFFFFFFFFFF)\n"
    "  H                     this help\n"
    "After a command, remove the card before the next one (a tap re-triggers).\n";

static int is_number(const char *s)
{
    if (!*s) return 0;
    for (; *s; s++) if (!isdigit((unsigned char)*s)) return 0;
    return 1;
}

static void handle(char *line)
{
    char *argv[4];
    int n = 0;
    char *tok = strtok(line, " \t");
    while (tok && n < 3) { argv[n++] = tok; tok = strtok(NULL, " \t"); }
    argv[n] = NULL;
    if (!argv[0]) return;

    char cmd = (char)toupper((unsigned char)argv[0][0]);
    if (cmd == 'H' || cmd == '?') { printf("%s", HELP); fflush(stdout); return; }

    if (strcmp(argv[0], "key") == 0) {
        uint8_t kb[RC522_MIFARE_KEY_SIZE];
        if (argv[1] && parse_hex(argv[1], kb, RC522_MIFARE_KEY_SIZE)) {
            memcpy(g_key.value, kb, sizeof(kb));
            printf("key set\n");
        }
        else {
            printf("usage: key <12hex>   current: ");
            hexline(g_key.value, sizeof(g_key.value));
        }
        fflush(stdout);
        return;
    }

    cmd_t c = { 0 };
    if (strcmp(argv[0], "dump") == 0) {
        c.op = CMD_DUMP;
    }
    else if (strcmp(argv[0], "read") == 0) {
        if (!argv[1] || !is_number(argv[1])) { printf("usage: read <blk>\n"); fflush(stdout); return; }
        c.op = CMD_READ;
        c.block = (uint8_t)atoi(argv[1]);
    }
    else if (strcmp(argv[0], "write") == 0) {
        if (!argv[1] || !argv[2] || !is_number(argv[1])) {
            printf("usage: write <blk> <32hex>\n"); fflush(stdout); return;
        }
        if (!parse_hex(argv[2], c.data, RC522_MIFARE_BLOCK_SIZE)) {
            printf("data must be exactly 32 hex chars\n"); fflush(stdout); return;
        }
        c.op = CMD_WRITE;
        c.block = (uint8_t)atoi(argv[1]);
    }
    else {
        printf("? %s (H = help)\n", argv[0]);
        fflush(stdout);
        return;
    }

    if (xQueueSend(cmd_q, &c, 0) != pdTRUE) {
        printf("a command is already pending - present the card (or remove it) first\n");
    }
    else {
        printf("armed; present the card\n");
    }
    fflush(stdout);
}

static void console_task(void *arg)
{
    (void)arg;
    char line[80];
    size_t n = 0;

    for (;;) {
        int c = getchar();
        if (c < 0) { vTaskDelay(pdMS_TO_TICKS(10)); continue; }
        if (c == '\r' || c == '\n') {
            if (n) { line[n] = '\0'; putchar('\n'); fflush(stdout); handle(line); n = 0; }
        }
        else if (c == 8 || c == 127) {
            if (n) { n--; fputs("\b \b", stdout); fflush(stdout); }
        }
        else if (c >= 32 && n < sizeof(line) - 1) {
            line[n++] = (char)c;
            putchar(c);
            fflush(stdout);
        }
    }
}

void app_main(void)
{
    cmd_q = xQueueCreate(1, sizeof(cmd_t));

    rc522_spi_create(&spi_conf, &driver);
    rc522_driver_install(driver);

    rc522_config_t cfg = { .driver = driver };
    rc522_create(&cfg, &scanner);
    rc522_register_events(scanner, RC522_EVENT_PICC_STATE_CHANGED, on_picc_state_changed, NULL);
    rc522_start(scanner);

    xTaskCreate(console_task, "console", 4096, NULL, 5, NULL);

    printf("\nrc522-c3 ready: SPI SCLK=%d MISO=%d MOSI=%d CS=%d RST=%d\n"
           "key A = FFFFFFFFFFFF. Type H for help, tap a card to read its UID.\n",
           BUS_SCLK, BUS_MISO, BUS_MOSI, DEV_CS, DEV_RST);
    fflush(stdout);
}
