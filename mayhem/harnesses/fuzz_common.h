// Shared helpers for the libcanard fuzz harnesses (mayhem/ layer, not upstream code).
// A size-checking allocator (the canard_mem_t contract: free() receives the exact size that was allocated,
// as upstream's own tests/src/helpers.h instrumented_allocator enforces), an optional input-driven
// allocation-failure mask, a fake monotonic clock, and a byte reader. All state is reset per input.
#ifndef FUZZ_COMMON_H
#define FUZZ_COMMON_H
#include <canard.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct
{
    const uint8_t* p;
    size_t         n;
} fz_reader_t;

static inline uint8_t fz_u8(fz_reader_t* r)
{
    if (r->n == 0) {
        return 0;
    }
    r->n--;
    return *r->p++;
}
static inline uint16_t fz_u16(fz_reader_t* r)
{
    const uint16_t lo = fz_u8(r);
    return (uint16_t)(lo | ((uint16_t)fz_u8(r) << 8U));
}
static inline uint32_t fz_u32(fz_reader_t* r)
{
    const uint32_t lo = fz_u16(r);
    return lo | ((uint32_t)fz_u16(r) << 16U);
}
// Take up to n bytes; returns the count actually available.
static inline size_t fz_take(fz_reader_t* r, size_t n, const uint8_t** out)
{
    if (n > r->n) {
        n = r->n;
    }
    *out = r->p;
    r->p += n;
    r->n -= n;
    return n;
}

typedef struct
{
    size_t   outstanding;   // live allocations
    uint64_t fail_mask;     // allocation i fails iff bit (i % 64) is set
    uint64_t counter;
} fz_heap_t;

#define FZ_MAGIC 0xC4A2D5E1U
typedef struct
{
    size_t   size;
    uint32_t magic;
    uint32_t pad;
} fz_hdr_t;

static inline void* fz_alloc(const canard_mem_t mem, const size_t size)
{
    fz_heap_t* const h  = (fz_heap_t*)mem.context;
    const uint64_t   i  = h->counter++;
    if ((h->fail_mask >> (i % 64U)) & 1U) {
        return NULL;
    }
    fz_hdr_t* const hdr = (fz_hdr_t*)malloc(sizeof(fz_hdr_t) + size);
    if (hdr == NULL) {
        return NULL;
    }
    hdr->size  = size;
    hdr->magic = FZ_MAGIC;
    memset(hdr + 1, 0xA5, size); // uninitialized-memory canary
    h->outstanding++;
    return hdr + 1;
}

static inline void fz_free(const canard_mem_t mem, const size_t size, void* const ptr)
{
    fz_heap_t* const h = (fz_heap_t*)mem.context;
    if (ptr == NULL) {
        return;
    }
    fz_hdr_t* const hdr = ((fz_hdr_t*)ptr) - 1;
    if ((hdr->magic != FZ_MAGIC) || (hdr->size != size) || (h->outstanding == 0)) {
        abort(); // the library freed with the wrong size, double-freed, or freed a foreign pointer
    }
    hdr->magic = 0;
    h->outstanding--;
    free(hdr);
}

static const canard_mem_vtable_t fz_mem_vtable = { .free = fz_free, .alloc = fz_alloc };

static inline canard_mem_set_t fz_mem_set(fz_heap_t* const h)
{
    const canard_mem_t m = { .vtable = &fz_mem_vtable, .context = h };
    const canard_mem_set_t s = { .tx_transfer = m, .tx_frame = m, .rx_session = m, .rx_payload = m, .rx_filters = m };
    return s;
}

// Read every byte of a view so ASan sees any out-of-bounds payload view.
static inline uint32_t fz_touch(const canard_bytes_t v)
{
    uint32_t acc = 0;
    for (size_t i = 0; i < v.size; i++) {
        acc += ((const uint8_t*)v.data)[i];
    }
    return acc;
}

// Filter callback: validate each filter the library generates (canonical form), accept it.
static inline bool fz_filter(canard_t* self, size_t count, const canard_filter_t* filters)
{
    if ((self == NULL) || (count > self->rx.filter_count) || ((count > 0) && (filters == NULL))) {
        abort();
    }
    for (size_t i = 0; i < count; i++) {
        if ((filters[i].extended_can_id > 0x1FFFFFFFU) || (filters[i].extended_mask > 0x1FFFFFFFU)) {
            abort();
        }
    }
    return true;
}
#endif
