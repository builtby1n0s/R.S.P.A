#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#include <stdint.h>
#include <stdlib.h>
#include <sodium.h>
#include <string.h>

/* Initialize the shared Windows stack-protector guard before any RSPA key
 * operation. This bootstrap cannot save/check the slot while changing it. */
extern uintptr_t __stack_chk_guard;
static const uintptr_t terminator_guard = UINT64_C(0xff0a000000000000);

static void __attribute__((constructor(101), no_stack_protector)) initialize_stack_guard(void)
{
    if (__stack_chk_guard != 0) {
        if (__stack_chk_guard == terminator_guard) abort();
        return;
    }
    if (BCryptGenRandom(NULL, (PUCHAR)&__stack_chk_guard, sizeof __stack_chk_guard,
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0 ||
        __stack_chk_guard == 0 || __stack_chk_guard == terminator_guard) {
        abort();
    }
}

extern void rspa_nativeinit(void);
extern int rspa_ada_check_outer(const void *, const void *, size_t, const void *, size_t);
extern int rspa_ada_open_private(const void *, const void *, const void *, size_t, const void *, size_t,
                                 void *, size_t);
extern int rspa_ada_open_record(const void *, const void *, const void *, size_t, const void *, size_t,
                                void *, size_t, void *, size_t, size_t *);
extern int rspa_ada_seal_record(const void *, const void *, const void *, const void *, size_t,
                                const void *, size_t, void *, size_t, size_t *);

static BOOL CALLBACK initialize(PINIT_ONCE once, PVOID parameter, PVOID *context)
{
    const char *version;
    (void)once;
    (void)parameter;
    (void)context;
    if (__stack_chk_guard == 0 || __stack_chk_guard == terminator_guard) return FALSE;
    if (sodium_init() < 0) return FALSE;
    version = sodium_version_string();
    if (!version || strcmp(version, "1.0.22") != 0) return FALSE;
    rspa_nativeinit();
    return TRUE;
}

int rspa_initialize(void)
{
    static INIT_ONCE once = INIT_ONCE_STATIC_INIT;
    /* Windows caches success and lets a later caller retry after FALSE. */
    return InitOnceExecuteOnce(&once, initialize, NULL, NULL) ? 0 : -1;
}

/* Every externally supported entry point reaches the binder before Ada.
 * -2 indicates initialization failure. All buffers remain untouched. */
int rspa_check_outer(const void *mac, const void *ad, size_t ad_len, const void *wire, size_t wire_len)
{
    if (rspa_initialize() != 0) return -2;
    return rspa_ada_check_outer(mac, ad, ad_len, wire, wire_len);
}

int rspa_open_private(const void *enc, const void *mac, const void *ad, size_t ad_len,
                      const void *wire, size_t wire_len, void *work, size_t work_len)
{
    if (rspa_initialize() != 0) return -2;
    return rspa_ada_open_private(enc, mac, ad, ad_len, wire, wire_len, work, work_len);
}

int rspa_open_record(const void *enc, const void *mac, const void *ad, size_t ad_len,
                     const void *wire, size_t wire_len, void *scratch, size_t scratch_cap,
                     void *dest, size_t dest_cap, size_t *written)
{
    if (rspa_initialize() != 0) return -2;
    return rspa_ada_open_record(enc, mac, ad, ad_len, wire, wire_len, scratch, scratch_cap,
                                dest, dest_cap, written);
}

int rspa_seal_record(const void *enc, const void *mac, const void *nonce, const void *ad, size_t ad_len,
                     const void *message, size_t message_len, void *dest, size_t dest_cap, size_t *written)
{
    if (rspa_initialize() != 0) return -2;
    return rspa_ada_seal_record(enc, mac, nonce, ad, ad_len, message, message_len, dest, dest_cap, written);
}

/* Internal Rust stream bridge. Reject numerically invalid ranges before Ada
 * overlays a foreign address. Direct native callers still own pointer validity. */
extern void rspa_ada_stream_reset(void *);
extern uint32_t rspa_ada_stream_advance(uint32_t, void *, const void *, uint32_t);
extern int rspa_ada_stream_can_read(uint32_t, uint32_t);
extern uint32_t rspa_ada_stream_failure(uint32_t, uint32_t);
extern int rspa_ada_stream_finish(uint32_t);
extern uint32_t rspa_ada_stream_inspect(uint32_t, uint32_t, const void *, uint32_t, uint32_t *);
extern int rspa_ada_stream_encode(const void *, uint32_t, uint32_t, void *, uint32_t);

static int stream_range(const void *ptr, size_t size)
{
    return !size || (ptr && (uintptr_t)ptr <= UINTPTR_MAX - size);
}

static int stream_disjoint(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return stream_range(a, n) && stream_range(b, m) &&
        (!n || !m || (x <= y ? n <= y-x : m <= x-y));
}

void rspa_stream_reset(void *chain)
{
    if (stream_range(chain, 40) && rspa_initialize() == 0) rspa_ada_stream_reset(chain);
}

uint32_t rspa_stream_advance(uint32_t index, void *chain, const void *wire, uint32_t n)
{
    if (!stream_disjoint(chain, 40, wire, n) || rspa_initialize()) return UINT32_MAX;
    return rspa_ada_stream_advance(index, chain, wire, n);
}

int rspa_stream_can_read(uint32_t state, uint32_t index)
{
    return !rspa_initialize() && rspa_ada_stream_can_read(state, index);
}

uint32_t rspa_stream_failure(uint32_t state, uint32_t retryable)
{
    return rspa_initialize() ? 2 : rspa_ada_stream_failure(state, retryable);
}

int rspa_stream_finish(uint32_t state)
{
    return !rspa_initialize() && rspa_ada_stream_finish(state);
}

uint32_t rspa_stream_inspect(uint32_t state, uint32_t index, const void *data, uint32_t n, uint32_t *used)
{
    if ((uintptr_t)used % _Alignof(uint32_t) || !stream_disjoint(used, sizeof *used, data, n) ||
        rspa_initialize()) return 2;
    return rspa_ada_stream_inspect(state, index, data, n, used);
}

int rspa_stream_encode(const void *data, uint32_t n, uint32_t final, void *out, uint32_t cap)
{
    if (!stream_disjoint(data, n, out, cap) || rspa_initialize()) return -1;
    return rspa_ada_stream_encode(data, n, final, out, cap);
}
