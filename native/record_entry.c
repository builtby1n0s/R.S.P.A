#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#include <stdint.h>
#include <stdlib.h>
#include <sodium.h>
#include <string.h>

/* libssp's default-priority constructor leaves a preinitialized guard alone.
 * Seed the same GCC ABI slot first, before any RSPA operation. This bootstrap
 * itself must never save/check the slot while changing it. */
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
