/*
 * RC522 / MFRC522 card tool for ESP32-C3 (ESP-IDF).
 *
 * Reads and writes MIFARE Classic blocks and Ultralight/NTAG pages over the
 * serial console. The rc522 component (abobija/rc522) runs its own polling
 * task; a scan fires the ACTIVE event once per card presentation, so:
 *
 *     type a command  ->  present the card  ->  it acts  ->  remove card
 *
 * (The card stays ACTIVE, as the component expects; a new command needs a
 *  fresh presentation to re-trigger the event.)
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
#include "picc/rc522_nxp.h"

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
typedef enum { CMD_NONE = 0, CMD_READ, CMD_WRITE, CMD_DUMP, CMD_READP, CMD_WRITEP, CMD_SETUID } op_t;
typedef struct
{
    op_t op;
    uint8_t block;                              /* block (classic) or page (ntag) */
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

/* ---- card type predicates -------------------------------------------- */
static bool is_classic(rc522_picc_type_t t)
{
    return t == RC522_PICC_TYPE_MIFARE_MINI || t == RC522_PICC_TYPE_MIFARE_1K || t == RC522_PICC_TYPE_MIFARE_4K;
}

static bool is_nxp(rc522_picc_type_t t)
{
    switch (t) {
    case RC522_PICC_TYPE_MIFARE_UL:
    case RC522_PICC_TYPE_MIFARE_UL_:
    case RC522_PICC_TYPE_MIFARE_UL_C:
    case RC522_PICC_TYPE_MIFARE_UL_EV1_1:
    case RC522_PICC_TYPE_MIFARE_UL_EV1_2:
    case RC522_PICC_TYPE_MIFARE_UL_NANO:
    case RC522_PICC_TYPE_MIFARE_UL_AES:
    case RC522_PICC_TYPE_NTAG2xx:
    case RC522_PICC_TYPE_NTAG213:
    case RC522_PICC_TYPE_NTAG215:
    case RC522_PICC_TYPE_NTAG216:
        return true;
    default:
        return false;
    }
}

/* SAK only says "Ultralight or NTAG"; GET_VERSION refines it. */
static rc522_picc_type_t refine_type(rc522_picc_t *p)
{
    if (p->type == RC522_PICC_TYPE_MIFARE_UL) {
        rc522_picc_type_t t;
        if (rc522_nxp_get_type(scanner, p, &t) == ESP_OK) return t;
    }
    return p->type;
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
    if (block == 0)
        printf("warn: block 0 is the manufacturer block (UID) - real cards refuse writes; use block 1+\n");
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

/* Set the UID (block 0) on a "magic"/UID-writable clone card (gen2). Genuine
 * NXP cards are OTP: block 0 write NAKs. BCC = XOR of the four UID bytes. */
static void do_setuid(rc522_picc_t *p, const uint8_t *uid4)
{
    uint8_t b0[16] = { 0 };
    memcpy(b0, uid4, 4);
    b0[4] = uid4[0] ^ uid4[1] ^ uid4[2] ^ uid4[3];             /* BCC */
    b0[5] = 0x08;                                              /* SAK: MIFARE 1K */
    b0[6] = 0x04;
    b0[7] = 0x00;                                              /* ATQA */
    static const uint8_t mfg[8] = { 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69 };
    memcpy(b0 + 8, mfg, 8);

    printf("new block 0: ");
    hexline(b0, sizeof(b0));

    esp_err_t e = rc522_mifare_auth(scanner, p, 0, &g_key);
    if (e != ESP_OK) { printf("auth fail (0x%x) - sector 0 key?\n", e); return; }

    e = rc522_mifare_write(scanner, p, 0, b0);
    if (e != ESP_OK) {
        printf("write fail (0x%x) - not UID-writable (needs a magic/gen2 card, not genuine)\n", e);
        return;
    }
    uint8_t rb[16];
    if (rc522_mifare_read(scanner, p, 0, rb) == ESP_OK && memcmp(rb, b0, sizeof(b0)) == 0)
        printf("UID set to %02x%02x%02x%02x (verified)\n", uid4[0], uid4[1], uid4[2], uid4[3]);
    else
        printf("wrote but verify mismatch - likely gen1a magic (needs backdoor) or OTP\n");
}

/* Classic: auth sector, read its blocks. Do NOT deauth between sectors:
 * re-auth after StopCrypto1 fails on these cards (the component's own
 * memory_dump example never deauths mid-dump). Deauth once, in the handler. */
static void dump_classic(rc522_picc_t *p)
{
    rc522_mifare_desc_t d;
    if (rc522_mifare_get_desc(p, &d) != ESP_OK) { printf("not MIFARE Classic\n"); return; }

    printf("%u sectors:\n", d.number_of_sectors);
    for (uint8_t s = 0; s < d.number_of_sectors; s++) {
        rc522_mifare_sector_desc_t sd;
        if (rc522_mifare_get_sector_desc(s, &sd) != ESP_OK) continue;

        if (rc522_mifare_auth_sector(scanner, p, &sd, &g_key) != ESP_OK) {
            printf("-- sector %2u: auth fail (wrong key?)\n", s);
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
    }
}

/* Ultralight / NTAG: READ returns 4 pages (16 bytes) at a time. */
static void dump_pages(rc522_picc_t *p, rc522_picc_type_t type)
{
    uint8_t pages = rc522_nxp_get_page_count(type);
    if (pages == 0) pages = 45;   /* ponytail: unknown UL/NTAG -> assume NTAG213 size */

    for (uint8_t start = 0; start < pages; start += 4) {
        uint8_t addr = (start + 4 <= pages) ? start : (pages > 4 ? pages - 4 : 0);
        uint8_t buf[16];
        if (rc522_nxp_read(scanner, p, addr, buf) != ESP_OK) break;
        for (uint8_t i = 0; i < 4; i++) {
            uint8_t pg = addr + i;
            if (pg < start || pg >= pages) continue;
            printf("%3u: ", (unsigned)pg);
            hexline(&buf[i * 4], 4);
        }
    }
}

static void do_readp(rc522_picc_t *p, uint8_t page)
{
    uint8_t buf[16];
    esp_err_t e = rc522_nxp_read(scanner, p, page, buf);
    if (e != ESP_OK) { printf("read fail (0x%x)\n", e); return; }
    for (uint8_t i = 0; i < 4; i++) {
        printf("%3u: ", (unsigned)(page + i));
        hexline(&buf[i * 4], 4);
    }
}

static void do_writep(rc522_picc_t *p, rc522_picc_type_t type, uint8_t page, const uint8_t *d4)
{
    if (page < 4) printf("warn: page <4 is UID/lock/config - writing it can brick the tag\n");

    rc522_picc_t p2 = *p;    /* rc522_nxp_write gates on picc->type; use the refined one */
    p2.type = type;
    esp_err_t e = rc522_nxp_write(scanner, &p2, page, d4);
    if (e != ESP_OK) { printf("write fail (0x%x)\n", e); return; }

    uint8_t rb[16];
    if (rc522_nxp_read(scanner, p, page, rb) == ESP_OK && memcmp(rb, d4, 4) == 0) {
        printf("page %3u written, verified: ", page);
        hexline(d4, 4);
    }
    else {
        printf("page %3u write acked but verify MISMATCH\n", page);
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

    rc522_picc_type_t type = refine_type(p);

    printf("\ncard ");
    print_uid(p);
    printf("  %s\n", rc522_picc_type_name(type));
    fflush(stdout);

    cmd_t c;
    if (xQueueReceive(cmd_q, &c, 0) != pdTRUE) return;   /* no command armed: just report */

    switch (c.op) {
    case CMD_READ:
        if (is_classic(type)) do_read(p, c.block);
        else printf("not MIFARE Classic - use readp <page>\n");
        break;
    case CMD_WRITE:
        if (is_classic(type)) do_write(p, c.block, c.data);
        else printf("not MIFARE Classic - use writep <page> <8hex>\n");
        break;
    case CMD_SETUID:
        if (is_classic(type)) do_setuid(p, c.data);
        else printf("setuid needs a MIFARE Classic card\n");
        break;
    case CMD_DUMP:
        if (is_classic(type)) dump_classic(p);
        else if (is_nxp(type)) dump_pages(p, type);
        else printf("unsupported card type\n");
        break;
    case CMD_READP:
        if (is_nxp(type)) do_readp(p, c.block);
        else printf("not UL/NTAG - use read <blk>\n");
        break;
    case CMD_WRITEP:
        if (is_nxp(type)) do_writep(p, type, c.block, c.data);
        else printf("not UL/NTAG - use write <blk> <32hex>\n");
        break;
    default: break;
    }
    rc522_mifare_deauth(scanner, p);
    fflush(stdout);
}

/* ---- console ---------------------------------------------------------- */
static const char HELP[] =
    "RC522 card tool - MIFARE Classic blocks + Ultralight/NTAG pages\n"
    "  Tap a card any time to print its UID + type.\n"
    "  Card commands arm themselves; then present the card; remove before next.\n"
    "Classic:\n"
    "  read <blk>             read block (0-63 on 1K), 16 bytes\n"
    "  write <blk> <32hex>    write block (block 1+, not 0), verify\n"
    "  setuid <8hex>          set UID (block 0) on a magic/gen2 card\n"
    "NTAG / Ultralight:\n"
    "  readp <page>           read 4 pages (16 bytes) from <page>\n"
    "  writep <page> <8hex>   write 4 bytes to one page (user pages >= 4)\n"
    "Any:\n"
    "  dump                   dump all readable blocks / pages\n"
    "  key <12hex>            Classic Key A (default FFFFFFFFFFFF)\n"
    "  H                      this help\n";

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
    else if (strcmp(argv[0], "setuid") == 0) {
        if (!argv[1] || !parse_hex(argv[1], c.data, 4)) {
            printf("usage: setuid <8hex>   e.g. setuid e54562f4\n"); fflush(stdout); return;
        }
        c.op = CMD_SETUID;
    }
    else if (strcmp(argv[0], "readp") == 0) {
        if (!argv[1] || !is_number(argv[1])) { printf("usage: readp <page>\n"); fflush(stdout); return; }
        c.op = CMD_READP;
        c.block = (uint8_t)atoi(argv[1]);
    }
    else if (strcmp(argv[0], "writep") == 0) {
        if (!argv[1] || !argv[2] || !is_number(argv[1])) {
            printf("usage: writep <page> <8hex>\n"); fflush(stdout); return;
        }
        if (!parse_hex(argv[2], c.data, RC522_NXP_PAGE_SIZE)) {
            printf("data must be exactly 8 hex chars\n"); fflush(stdout); return;
        }
        c.op = CMD_WRITEP;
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
           "key A = FFFFFFFFFFFF. Type H, tap a card to read its UID.\n",
           BUS_SCLK, BUS_MISO, BUS_MOSI, DEV_CS, DEV_RST);
    fflush(stdout);
}
