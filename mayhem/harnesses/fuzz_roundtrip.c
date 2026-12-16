// fuzz_roundtrip: the TX path looped back into RX. A sender node enqueues transfers of every kind (Cyphal v1
// 16b/13b messages, requests, responses; UAVCAN v0 messages, requests, responses) with input-chosen priority,
// port, transfer-ID, deadline, payload length and fragmentation into a canard_bytes_chain_t, in classic CAN or
// CAN FD. canard_poll() ejects frames through the tx callback, which (input-driven) accepts or back-pressures each
// frame, may retain it with canard_refcount_inc() for a later canard_refcount_dec(), and feeds every accepted frame
// into a receiver node's canard_ingest_frame(). The receiver checks that every delivered payload is a prefix of the
// bytes sent (payload bytes are a pattern of port/transfer-ID/offset), so TX segmentation, padding and CRC and RX
// reassembly check each other.
//
// Input: [flags u8: bit0 CAN FD][queue_capacity u8] then opcodes [op u8][operands...]; the tx callback also
// consumes one byte per frame offered to it.
#include "fuzz_common.h"

#define SENDER_NODE   10U
#define RECEIVER_NODE 20U
#define V0_MSG_SEED   0x1D2BU
#define V0_SVC_SEED   0x4A71U
#define MAX_RETAINED  32U
#define MAX_PAYLOAD   1500U

static canard_us_t   g_now;
static fz_reader_t   g_r;
static canard_t      g_rx;
static canard_bytes_t g_retained[MAX_RETAINED];
static size_t        g_retained_n;
static size_t        g_expected_len[CANARD_KIND_COUNT][CANARD_TRANSFER_ID_MODULO];
static size_t        g_delivered;

static const uint16_t k_ports[CANARD_KIND_COUNT] = { 4321, 1000, 77, 77, 341, 1, 1 };

static uint8_t pattern(const unsigned kind, const unsigned tid, const size_t i)
{
    return (uint8_t)((kind * 59U) + (tid * 7U) + (i * 13U) + 1U);
}

static canard_us_t now_cb(const canard_t* self)
{
    (void)self;
    return g_now;
}

static bool tx_cb(canard_t* self, void* uc, canard_us_t dl, uint_least8_t iface, bool fd, uint32_t id, canard_bytes_t d)
{
    (void)self, (void)uc, (void)dl, (void)fd;
    const uint8_t decision = fz_u8(&g_r);
    if ((decision & 3U) == 3U) {
        return false; // back-pressure: the frame stays queued
    }
    if ((d.size > CANARD_MTU_CAN_FD) || ((d.size > 0) && (d.data == NULL)) || (id > 0x1FFFFFFFU)) {
        abort();
    }
    if (((decision & 4U) != 0) && (g_retained_n < MAX_RETAINED)) {
        canard_refcount_inc(d); // the application may retain an ejected frame beyond the callback (canard.h)
        g_retained[g_retained_n++] = d;
    }
    if (!canard_ingest_frame(&g_rx, g_now, iface, id, d)) {
        abort();
    }
    return true;
}

static void on_message(canard_subscription_t* self,
                       canard_us_t            ts,
                       canard_prio_t          prio,
                       uint_least8_t          src,
                       uint_least8_t          tid,
                       canard_payload_t       payload)
{
    (void)ts, (void)prio;
    if ((src != SENDER_NODE) || (tid > CANARD_TRANSFER_ID_MAX)) {
        abort();
    }
    const unsigned kind = (unsigned)self->kind;
    const size_t   sent = g_expected_len[kind][tid];
    const size_t   n    = (payload.view.size < sent) ? payload.view.size : sent;
    for (size_t i = 0; i < n; i++) {
        if (((const uint8_t*)payload.view.data)[i] != pattern(kind, tid, i)) {
            abort(); // the receiver reassembled bytes the sender never sent
        }
    }
    g_delivered++;
    if (payload.origin.data != NULL) {
        const canard_mem_t m = self->owner->mem.rx_payload;
        m.vtable->free(m, payload.origin.size, payload.origin.data);
    }
}

static const canard_vtable_t              vtable     = { .now = now_cb, .tx = tx_cb, .filter = fz_filter };
static const canard_subscription_vtable_t sub_vtable = { .on_message = on_message };

static void release_retained(canard_t* tx)
{
    for (size_t i = 0; i < g_retained_n; i++) {
        canard_refcount_dec(tx, g_retained[i]);
    }
    g_retained_n = 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    static uint8_t buf[MAX_PAYLOAD];
    g_r = (fz_reader_t){ data, size };
    fz_heap_t heap_tx = { 0 };
    fz_heap_t heap_rx = { 0 };
    g_now             = 1000;
    g_retained_n      = 0;
    g_delivered       = 0;
    memset(g_expected_len, 0, sizeof(g_expected_len));

    const uint8_t flags    = fz_u8(&g_r);
    const size_t  capacity = 1U + fz_u8(&g_r);

    canard_t tx;
    if (!canard_new(&tx, &vtable, fz_mem_set(&heap_tx), CANARD_IFACE_BITMAP_ALL, capacity, 1, 0) ||
        !canard_new(&g_rx, &vtable, fz_mem_set(&heap_rx), CANARD_IFACE_BITMAP_ALL, 1, 2, 0)) {
        abort();
    }
    tx.tx.fd = (flags & 1U) != 0;
    (void)canard_set_node_id(&tx, SENDER_NODE);
    (void)canard_set_node_id(&g_rx, RECEIVER_NODE);

    canard_subscription_t subs[CANARD_KIND_COUNT];
    const canard_us_t     tmo = 1000000;
    const size_t          ext = 1200;
    canard_subscription_t* got[CANARD_KIND_COUNT] = {
        canard_subscribe_16b(&g_rx, &subs[0], k_ports[0], ext, tmo, &sub_vtable),
        canard_subscribe_13b(&g_rx, &subs[1], k_ports[1], 100, tmo, &sub_vtable),
        canard_subscribe_response(&g_rx, &subs[2], k_ports[2], ext, &sub_vtable),
        canard_subscribe_request(&g_rx, &subs[3], k_ports[3], 33, tmo, &sub_vtable),
        canard_v0_subscribe(&g_rx, &subs[4], k_ports[4], V0_MSG_SEED, ext, tmo, &sub_vtable),
        canard_v0_subscribe_response(&g_rx, &subs[5], (uint8_t)k_ports[5], V0_SVC_SEED, ext, &sub_vtable),
        canard_v0_subscribe_request(&g_rx, &subs[6], (uint8_t)k_ports[6], V0_SVC_SEED, 64, tmo, &sub_vtable),
    };
    for (size_t i = 0; i < CANARD_KIND_COUNT; i++) {
        if (got[i] != &subs[i]) {
            abort();
        }
    }

    size_t ops = 0;
    while ((g_r.n > 0) && (ops++ < 1024U)) {
        const uint8_t op = fz_u8(&g_r);
        switch (op & 3U) {
            case 0:
            case 1: { // enqueue a transfer
                const unsigned      kind  = (op >> 2U) % CANARD_KIND_COUNT;
                const canard_prio_t prio  = (canard_prio_t)((op >> 5U) & 7U);
                const uint8_t       tid   = fz_u8(&g_r) & CANARD_TRANSFER_ID_MAX;
                const size_t        len   = fz_u16(&g_r) % MAX_PAYLOAD;
                const size_t        cut1  = len ? (fz_u16(&g_r) % (len + 1U)) : 0;
                const size_t        cut2  = (len - cut1) ? (cut1 + (fz_u16(&g_r) % (len - cut1 + 1U))) : cut1;
                const canard_us_t   dl    = g_now + ((canard_us_t)fz_u8(&g_r) * 1000);
                const uint8_t       ifb   = (fz_u8(&g_r) % CANARD_IFACE_BITMAP_ALL) + 1U;
                for (size_t i = 0; i < len; i++) {
                    buf[i] = pattern(kind, tid, i);
                }
                const canard_bytes_chain_t c3 = { .bytes = { len - cut2, buf + cut2 }, .next = NULL };
                const canard_bytes_chain_t c2 = { .bytes = { cut2 - cut1, buf + cut1 }, .next = &c3 };
                const canard_bytes_chain_t c1 = { .bytes = { cut1, buf }, .next = &c2 };
                const uint16_t p = k_ports[kind];
                size_t* const  e = &g_expected_len[kind][tid];
                *e = ((*e == 0) || (len < *e)) ? len : *e; // conservative when a transfer-ID is reused
                switch (kind) {
                    case 0: (void)canard_publish_16b(&tx, dl, ifb, prio, p, tid, c1, NULL); break;
                    case 1: (void)canard_publish_13b(&tx, dl, ifb, prio, p, tid, c1, NULL); break;
                    case 2: (void)canard_respond(&tx, dl, prio, p, RECEIVER_NODE, tid, c1, NULL); break;
                    case 3: (void)canard_request(&tx, dl, prio, p, RECEIVER_NODE, tid, c1, NULL); break;
                    case 4: (void)canard_v0_publish(&tx, dl, ifb, prio, p, V0_MSG_SEED, tid, c1, NULL); break;
                    case 5:
                        (void)canard_v0_respond(&tx, dl, prio, (uint8_t)p, V0_SVC_SEED, RECEIVER_NODE, tid, c1, NULL);
                        break;
                    default:
                        (void)canard_v0_request(&tx, dl, prio, (uint8_t)p, V0_SVC_SEED, RECEIVER_NODE, tid, c1, NULL);
                        break;
                }
                break;
            }
            case 2: // poll the sender on the input-chosen writable interfaces; the receiver too
                g_now += (canard_us_t)(op >> 2U) * 500;
                canard_poll(&tx, fz_u8(&g_r) & CANARD_IFACE_BITMAP_ALL);
                canard_poll(&g_rx, 0);
                break;
            default: // release retained frames, or toggle CAN FD for subsequent v1 transfers
                if (op & 4U) {
                    tx.tx.fd = !tx.tx.fd;
                } else {
                    release_retained(&tx);
                }
                break;
        }
    }
    release_retained(&tx);
    for (size_t i = 0; i < CANARD_KIND_COUNT; i++) {
        canard_unsubscribe(&g_rx, &subs[i]);
    }
    canard_destroy(&g_rx);
    canard_destroy(&tx);
    return 0;
}
