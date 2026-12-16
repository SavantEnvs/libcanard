// fuzz_ops: a stateful stream of public API operations on one node — subscribe (all seven kinds, duplicate
// subscriptions included), unsubscribe (with sessions in flight), set_node_id, ingest_frame, poll (which
// regenerates acceptance filters via vtable.filter, with filter_count possibly smaller than the subscription
// count), clock advance, and subscription callbacks that unsubscribe themselves (the only re-entrancy the API
// allows, canard.h on_message). Allocation failures are driven by the input to reach the OOM paths.
//
// Input: [filter_count u8][node_id u8][fail_mask u64 LE] then opcodes, each [op u8][operands...].
#include "fuzz_common.h"

#define NSLOTS 8U

typedef struct
{
    canard_subscription_t sub;
    bool                  live;
    bool                  unsub_in_cb;
} slot_t;

static canard_us_t g_now;
static slot_t      g_slots[NSLOTS];
static uint32_t    g_sum;

static canard_us_t now_cb(const canard_t* self)
{
    (void)self;
    return g_now;
}
static bool tx_cb(canard_t* self, void* uc, canard_us_t dl, uint_least8_t iface, bool fd, uint32_t id, canard_bytes_t d)
{
    (void)self, (void)uc, (void)dl, (void)iface, (void)fd, (void)id;
    g_sum += fz_touch(d);
    return true;
}

static void on_message(canard_subscription_t* self,
                       canard_us_t            ts,
                       canard_prio_t          prio,
                       uint_least8_t          src,
                       uint_least8_t          tid,
                       canard_payload_t       payload)
{
    (void)ts, (void)prio, (void)src, (void)tid;
    slot_t* const sl = (slot_t*)self->user_context;
    if ((sl == NULL) || (&sl->sub != self) || !sl->live) {
        abort(); // delivered to a subscription that is not live (e.g. after it unsubscribed itself)
    }
    g_sum += fz_touch(payload.view);
    if (payload.origin.data != NULL) {
        const canard_mem_t m = self->owner->mem.rx_payload;
        m.vtable->free(m, payload.origin.size, payload.origin.data);
    }
    if (sl->unsub_in_cb) {
        canard_unsubscribe(self->owner, self);
        sl->live = false;
    }
}

static const canard_vtable_t              vtable     = { .now = now_cb, .tx = tx_cb, .filter = fz_filter };
static const canard_subscription_vtable_t sub_vtable = { .on_message = on_message };

static canard_subscription_t* do_subscribe(canard_t* self, slot_t* sl, uint8_t kind, uint16_t port, size_t extent,
                                           canard_us_t tmo, uint16_t seed)
{
    switch (kind % CANARD_KIND_COUNT) {
        case 0: return canard_subscribe_16b(self, &sl->sub, port, extent, tmo, &sub_vtable);
        case 1: return canard_subscribe_13b(self, &sl->sub, port, extent, tmo, &sub_vtable);
        case 2: return canard_subscribe_response(self, &sl->sub, port, extent, &sub_vtable);
        case 3: return canard_subscribe_request(self, &sl->sub, port, extent, tmo, &sub_vtable);
        case 4: return canard_v0_subscribe(self, &sl->sub, port, seed, extent, tmo, &sub_vtable);
        case 5: return canard_v0_subscribe_response(self, &sl->sub, (uint8_t)port, seed, extent, &sub_vtable);
        default: return canard_v0_subscribe_request(self, &sl->sub, (uint8_t)port, seed, extent, tmo, &sub_vtable);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fz_reader_t r    = { data, size };
    fz_heap_t   heap = { 0 };
    g_now            = 1000;
    g_sum            = 0;
    memset(g_slots, 0, sizeof(g_slots));

    const size_t  filter_count = fz_u8(&r) % 12U;
    const uint8_t node_id      = fz_u8(&r);
    const uint64_t mask_lo     = fz_u32(&r);
    heap.fail_mask             = mask_lo | ((uint64_t)fz_u32(&r) << 32U);

    canard_t self;
    if (!canard_new(&self, &vtable, fz_mem_set(&heap), CANARD_IFACE_BITMAP_ALL, 16, 0xBEEF, filter_count)) {
        abort();
    }
    (void)canard_set_node_id(&self, node_id);

    size_t ops = 0;
    while ((r.n > 0) && (ops++ < 4096U)) {
        const uint8_t op = fz_u8(&r);
        slot_t* const sl = &g_slots[(op >> 4U) % NSLOTS];
        switch (op & 0x0FU) {
            case 0:
            case 1: { // subscribe
                const uint8_t     kind   = fz_u8(&r);
                const uint16_t    port   = fz_u16(&r);
                const size_t      extent = fz_u16(&r) % 1100U;
                const canard_us_t tmo    = (canard_us_t)fz_u8(&r) * 20000;
                const uint16_t    seed   = fz_u16(&r);
                if (!sl->live) { // re-subscribing a live subscription object is a contract violation
                    canard_subscription_t* const got = do_subscribe(&self, sl, kind, port, extent, tmo, seed);
                    if (got == &sl->sub) {
                        sl->live             = true;
                        sl->sub.user_context = sl;
                    } else if ((got != NULL) && (canard_find_subscription(&self, got->kind, got->port_id) != got)) {
                        abort(); // a duplicate subscribe must return the existing live subscription
                    }
                }
                break;
            }
            case 2: // unsubscribe
                if (sl->live) {
                    canard_unsubscribe(&self, &sl->sub);
                    sl->live = false;
                }
                break;
            case 3: (void)canard_set_node_id(&self, fz_u8(&r)); break;
            case 4: sl->unsub_in_cb = !sl->unsub_in_cb; break;
            case 5: g_now += (canard_us_t)fz_u16(&r) * 64; break;
            case 6: canard_poll(&self, fz_u8(&r) & CANARD_IFACE_BITMAP_ALL); break;
            case 7: { // change the extent of a live subscription; in-flight slots retain the old one (canard.h)
                const size_t extent = fz_u16(&r) % 1100U;
                if (sl->live) {
                    sl->sub.extent = extent;
                }
                break;
            }
            default: { // ingest a frame
                const uint8_t  flags  = fz_u8(&r);
                const uint32_t can_id = fz_u32(&r) & 0x1FFFFFFFU;
                const uint8_t* fd     = NULL;
                const size_t   len    = fz_take(&r, fz_u8(&r) % 65U, &fd);
                const canard_bytes_t frame = { .size = len, .data = fd };
                g_now += (canard_us_t)(flags >> 1U) * 1024;
                if (!canard_ingest_frame(&self, g_now, flags & 1U, can_id, frame)) {
                    abort();
                }
                break;
            }
        }
    }
    canard_poll(&self, CANARD_IFACE_BITMAP_ALL);
    for (size_t i = 0; i < NSLOTS; i++) {
        if (g_slots[i].live) {
            canard_unsubscribe(&self, &g_slots[i].sub);
        }
    }
    canard_destroy(&self);
    return 0;
}
