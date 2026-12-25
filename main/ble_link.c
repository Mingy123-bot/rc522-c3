/*
 * BLE serial link for the RC522 tool.
 *
 * Exposes the Nordic UART Service so any generic BLE serial app works:
 *   RX 6e400002-...  write ASCII commands ("read 1\n")
 *   TX 6e400003-...  notifications carrying the console output
 * plus the phone app in android/.
 *
 * ponytail: open link (no pairing/bonding) - bench tool, commands are the
 * same ones the USB console already accepts without auth.
 */
#include <stdio.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "nvs_flash.h"

#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "host/ble_hs.h"
#include "host/util/util.h"
#include "services/gap/ble_svc_gap.h"
#include "services/gatt/ble_svc_gatt.h"

#include "ble_link.h"
#include "line_feed.h"

#define DEVICE_NAME "rc522-c3"

static const ble_uuid128_t svc_uuid =
    BLE_UUID128_INIT(0x9e, 0xca, 0xdc, 0x24, 0x0e, 0xe5, 0xa9, 0xe0,
                     0x93, 0xf3, 0xa3, 0xb5, 0x01, 0x00, 0x40, 0x6e);
static const ble_uuid128_t rx_uuid =
    BLE_UUID128_INIT(0x9e, 0xca, 0xdc, 0x24, 0x0e, 0xe5, 0xa9, 0xe0,
                     0x93, 0xf3, 0xa3, 0xb5, 0x02, 0x00, 0x40, 0x6e);
static const ble_uuid128_t tx_uuid =
    BLE_UUID128_INIT(0x9e, 0xca, 0xdc, 0x24, 0x0e, 0xe5, 0xa9, 0xe0,
                     0x93, 0xf3, 0xa3, 0xb5, 0x03, 0x00, 0x40, 0x6e);

static uint16_t rx_val_handle, tx_val_handle;
static uint16_t conn_handle = BLE_HS_CONN_HANDLE_NONE;
static volatile bool tx_subscribed;
static SemaphoreHandle_t tx_mu;
static QueueHandle_t line_q;
static uint8_t own_addr_type;

static int gap_event(struct ble_gap_event *ev, void *arg);

/* ---- GATT ------------------------------------------------------------- */

static line_feed_t rxq;

static void on_line(const char *line)
{
    if (line_q) xQueueSend(line_q, line, pdMS_TO_TICKS(50));
}

static int rx_write(struct os_mbuf *om)
{
    uint8_t buf[64];
    uint16_t len = 0;

    ble_hs_mbuf_to_flat(om, buf, sizeof(buf), &len);
    line_feed(&rxq, (const char *)buf, len, on_line);
    return 0;
}

static int gatt_access(uint16_t conn, uint16_t attr, struct ble_gatt_access_ctxt *ctxt, void *arg)
{
    (void)conn;
    (void)arg;
    if (ctxt->op == BLE_GATT_ACCESS_OP_WRITE_CHR && attr == rx_val_handle) return rx_write(ctxt->om);
    return BLE_ATT_ERR_UNLIKELY;
}

static const struct ble_gatt_svc_def svcs[] = { {
    .type = BLE_GATT_SVC_TYPE_PRIMARY,
    .uuid = &svc_uuid.u,
    .characteristics = (struct ble_gatt_chr_def[]) { {
        .uuid = &rx_uuid.u,
        .access_cb = gatt_access,
        .flags = BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_NO_RSP,
        .val_handle = &rx_val_handle,
    }, {
        .uuid = &tx_uuid.u,
        .access_cb = gatt_access,
        .flags = BLE_GATT_CHR_F_NOTIFY,
        .val_handle = &tx_val_handle,
    }, { 0 } },
}, { 0 } };

/* ---- advertising / connection ----------------------------------------- */

static void advertise(void)
{
    struct ble_gap_adv_params p = { 0 };
    struct ble_hs_adv_fields f = { 0 };
    const char *name = ble_svc_gap_device_name();

    f.flags = BLE_HS_ADV_F_DISC_GEN | BLE_HS_ADV_F_BREDR_UNSUP;
    f.name = (uint8_t *)name;
    f.name_len = strlen(name);
    f.name_is_complete = 1;
    ble_gap_adv_set_fields(&f);

    memset(&f, 0, sizeof(f));
    f.uuids128 = &svc_uuid;
    f.num_uuids128 = 1;
    f.uuids128_is_complete = 1;
    ble_gap_adv_rsp_set_fields(&f);

    p.conn_mode = BLE_GAP_CONN_MODE_UND;
    p.disc_mode = BLE_GAP_DISC_MODE_GEN;
    int rc = ble_gap_adv_start(own_addr_type, NULL, BLE_HS_FOREVER, &p, gap_event, NULL);
    if (rc && rc != BLE_HS_EALREADY) printf("ble: adv start failed rc=%d\n", rc);
}

static int gap_event(struct ble_gap_event *ev, void *arg)
{
    (void)arg;
    switch (ev->type) {
    case BLE_GAP_EVENT_CONNECT:
        if (ev->connect.status == 0) {
            conn_handle = ev->connect.conn_handle;
            printf("ble: connected\n");
        }
        else {
            advertise();
        }
        break;
    case BLE_GAP_EVENT_DISCONNECT:
        conn_handle = BLE_HS_CONN_HANDLE_NONE;
        tx_subscribed = false;
        printf("ble: disconnected (reason %d)\n", ev->disconnect.reason);
        advertise();
        break;
    case BLE_GAP_EVENT_SUBSCRIBE:
        if (ev->subscribe.attr_handle == tx_val_handle) tx_subscribed = ev->subscribe.cur_notify;
        break;
    case BLE_GAP_EVENT_ADV_COMPLETE:
        advertise();
        break;
    default:
        break;
    }
    return 0;
}

static void on_sync(void)
{
    ble_hs_util_ensure_addr(0);
    ble_hs_id_infer_auto(0, &own_addr_type);
    advertise();
}

static void on_reset(int reason)
{
    printf("ble: host reset (%d)\n", reason);
}

/* ---- TX --------------------------------------------------------------- */

void ble_link_emit(const char *s, size_t n)
{
    if (!tx_subscribed || conn_handle == BLE_HS_CONN_HANDLE_NONE || n == 0) return;

    xSemaphoreTake(tx_mu, portMAX_DELAY);
    size_t chunk = ble_att_mtu(conn_handle) - 3;   /* MTU 23 -> 20, 247 -> 244 */
    if (chunk < 20) chunk = 20;

    for (size_t off = 0; off < n; off += chunk) {
        size_t len = n - off < chunk ? n - off : chunk;
        int rc = BLE_HS_ENOMEM;
        /* The mbuf pool is the flow control: wait for the radio to drain it
         * rather than dropping text. Only give up if the link dies or the peer
         * stops acknowledging for 3 s (nobody is reading notifications). */
        for (int waited = 0; rc == BLE_HS_ENOMEM; waited += 2) {
            if (!tx_subscribed || conn_handle == BLE_HS_CONN_HANDLE_NONE) break;
            if (waited > 3000) { printf("ble: tx stalled, %u bytes lost\n", (unsigned)(n - off)); break; }
            struct os_mbuf *om = ble_hs_mbuf_from_flat(s + off, len);
            rc = om ? ble_gatts_notify_custom(conn_handle, tx_val_handle, om) : BLE_HS_ENOMEM;
            if (rc == BLE_HS_ENOMEM) vTaskDelay(pdMS_TO_TICKS(2));
        }
        if (rc == BLE_HS_ENOMEM) break;
        if (rc) { printf("ble: tx failed rc=%d\n", rc); break; }
    }
    xSemaphoreGive(tx_mu);
}

/* ---- start ------------------------------------------------------------ */

static void host_task(void *param)
{
    (void)param;
    nimble_port_run();
    nimble_port_freertos_deinit();
}

static void cmd_task(void *arg)
{
    char line[80];
    void (*cb)(char *) = arg;
    for (;;) {
        if (xQueueReceive(line_q, line, portMAX_DELAY) == pdTRUE) cb(line);
    }
}

void ble_link_start(void (*on_cmd)(char *line))
{
    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        nvs_flash_erase();
        nvs_flash_init();
    }

    tx_mu = xSemaphoreCreateMutex();
    line_q = xQueueCreate(4, 80);
    /* the BLE write callback only queues the line; the command runs here so a
     * blocking notification can never stall the NimBLE host task */
    xTaskCreate(cmd_task, "blecmd", 4096, on_cmd, 4, NULL);

    if (nimble_port_init() != ESP_OK) {
        printf("ble: nimble init failed\n");
        return;
    }
    ble_hs_cfg.sync_cb = on_sync;
    ble_hs_cfg.reset_cb = on_reset;

    ble_svc_gap_init();
    ble_svc_gatt_init();
    int rc = ble_gatts_count_cfg(svcs);
    if (rc == 0) rc = ble_gatts_add_svcs(svcs);
    if (rc != 0) { printf("ble: gatt register failed rc=%d\n", rc); return; }

    ble_svc_gap_device_name_set(DEVICE_NAME);
    nimble_port_freertos_init(host_task);
}
