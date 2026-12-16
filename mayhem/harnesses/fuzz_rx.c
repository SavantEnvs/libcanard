// fuzz_rx: a stream of raw CAN frames from the bus into canard_ingest_frame(), the library's untrusted-input
// entry point. A node with fixed Cyphal v1 and UAVCAN v0 subscriptions (messages, requests, responses) receives
// frames on both redundant interfaces, so v1/v0 CAN-ID + tail-byte parsing, multi-frame reassembly, transfer CRC,
// transfer-ID timeouts, node-ID occupancy/collision repair and session expiry in canard_poll() are all reached.
//
// Input: a sequence of records [dt u8][flags u8][can_id u32 LE][len u8][data len%65 bytes].
//   dt advances a fake monotonic clock by dt*4096 us; flags bit0 = iface index, bit1 = canard_poll after the frame.
#include "fuzz_common.h"

typedef struct
{
    fz_heap_t* heap;
    uint32_t   sum;
    size_t     deliveries;
} rx_ctx_t;

static canard_us_t g_now;
static rx_ctx_t    g_ctx;

static canard_us_t now_cb(const canard_t* self)
{
    (void)self;
    return g_now;
}
static bool tx_cb(canard_t* self, void* uc, canard_us_t dl, uint_least8_t iface, bool fd, uint32_t id, canard_bytes_t d)
{
    (void)self, (void)uc, (void)dl, (void)iface, (void)fd, (void)id, (void)d;
    return true;
}

static void on_message(canard_subscription_t* self,
                       canard_us_t            ts,
                       canard_prio_t          prio,
                       uint_least8_t          src,
                       uint_least8_t          tid,
                       canard_payload_t       payload)
{
    (void)ts;
    if ((prio >= CANARD_PRIO_COUNT) || (tid > CANARD_TRANSFER_ID_MAX) ||
        ((src > CANARD_NODE_ID_MAX) && (src != CANARD_NODE_ID_ANONYMOUS))) {
        abort();
    }
    g_ctx.sum += fz_touch(payload.view);
    g_ctx.deliveries++;
    if (payload.origin.data != NULL) {
        const canard_mem_t m = self->owner->mem.rx_payload;
        m.vtable->free(m, payload.origin.size, payload.origin.data);
    }
}

static const canard_vtable_t              vtable     = { .now = now_cb, .tx = tx_cb, .filter = fz_filter };
static const canard_subscription_vtable_t sub_vtable = { .on_message = on_message };

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fz_heap_t heap = { 0 };
    g_now          = 1000;
    memset(&g_ctx, 0, sizeof(g_ctx));
    g_ctx.heap = &heap;

    canard_t self;
    if (!canard_new(&self, &vtable, fz_mem_set(&heap), CANARD_IFACE_BITMAP_ALL, 64, 0x1234, 8)) {
        abort();
    }
    (void)canard_set_node_id(&self, 42);

    canard_subscription_t subs[12];
    canard_subscription_t* got[12] = { 0 };
    const canard_us_t      tmo     = CANARD_DEFAULT_TRANSFER_ID_TIMEOUT_us;
    const uint16_t         ns_seed = canard_v0_crc_seed_from_data_type_signature(0x0F0868D0C1A7C6F1ULL);
    const uint16_t         gni_seed = canard_v0_crc_seed_from_data_type_signature(0xEE468A8121C46A9EULL);
    got[0]  = canard_subscribe_16b(&self, &subs[0], 1234, 64, tmo, &sub_vtable);
    got[1]  = canard_subscribe_13b(&self, &subs[1], 7509, 7, tmo, &sub_vtable);
    got[2]  = canard_subscribe_13b(&self, &subs[2], 100, 300, tmo, &sub_vtable);
    got[3]  = canard_subscribe_request(&self, &subs[3], 430, 64, tmo, &sub_vtable);
    got[4]  = canard_subscribe_response(&self, &subs[4], 430, 64, &sub_vtable);
    got[5]  = canard_v0_subscribe(&self, &subs[5], 341, ns_seed, 7, tmo, &sub_vtable);
    got[6]  = canard_v0_subscribe(&self, &subs[6], 1, 0x1234, 16, tmo, &sub_vtable);
    got[7]  = canard_v0_subscribe_request(&self, &subs[7], 1, gni_seed, 400, tmo, &sub_vtable);
    got[8]  = canard_v0_subscribe_response(&self, &subs[8], 1, gni_seed, 400, &sub_vtable);
    got[9]  = canard_subscribe_16b(&self, &subs[9], 0, 0, 1000, &sub_vtable);
    got[10] = canard_subscribe_request(&self, &subs[10], 0, 2, 0, &sub_vtable);
    got[11] = canard_v0_subscribe(&self, &subs[11], 0xFFFF, 0, 1024, tmo, &sub_vtable);
    for (size_t i = 0; i < 12; i++) {
        if (got[i] != &subs[i]) {
            abort();
        }
    }
    canard_poll(&self, 0);

    fz_reader_t r = { data, size };
    while (r.n > 0) {
        g_now += (canard_us_t)fz_u8(&r) * 4096;
        const uint8_t  flags  = fz_u8(&r);
        const uint32_t can_id = fz_u32(&r) & 0x1FFFFFFFU;
        const uint8_t* fd     = NULL;
        const size_t   len    = fz_take(&r, fz_u8(&r) % 65U, &fd);
        const canard_bytes_t frame = { .size = len, .data = fd };
        if (!canard_ingest_frame(&self, g_now, flags & 1U, can_id, frame)) {
            abort(); // all arguments are within the documented contract
        }
        if (flags & 2U) {
            canard_poll(&self, CANARD_IFACE_BITMAP_ALL);
        }
    }
    g_now += 10 * tmo;
    canard_poll(&self, CANARD_IFACE_BITMAP_ALL);

    for (size_t i = 0; i < 12; i++) {
        canard_unsubscribe(&self, &subs[i]);
    }
    canard_destroy(&self);
    return 0;
}
