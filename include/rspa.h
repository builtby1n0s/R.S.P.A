/* R.S.P.A record ABI v1 for 64-bit Windows. Format 0x03. */
#ifndef RSPA_RECORD_V1_H
#define RSPA_RECORD_V1_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

#define RSPA_V1_ABI_VERSION 1u
#define RSPA_V1_KEY_BYTES 32u
#define RSPA_V1_MAX_AAD 4096u
#define RSPA_V1_MAX_PLAINTEXT 65536u
#define RSPA_V1_OVERHEAD 73u
#define RSPA_V1_MAX_RECORD (RSPA_V1_MAX_PLAINTEXT + RSPA_V1_OVERHEAD)
typedef struct rspa_v1_sealer rspa_v1_sealer;
typedef struct rspa_v1_opener rspa_v1_opener;
typedef int32_t rspa_v1_status;
enum {
    RSPA_V1_OK = 0, RSPA_V1_ARGUMENT = 1, RSPA_V1_INVALID_RECORD = 2,
    RSPA_V1_CAPACITY = 3, RSPA_V1_UNAVAILABLE = 4, RSPA_V1_BUDGET = 5,
    RSPA_V1_PROVIDER = 6
};

/* cdecl. Initialization is idempotent, thread-safe, and automatic on first use. */
/* Standalone records disclose exact length and can be replayed or reordered.
 * Protocols must authenticate sequence and completion separately. The API takes
 * AAD before plaintext. Erase caller-owned keys after provisioning. */
rspa_v1_status rspa_v1_memzero(uint8_t *data, size_t length);
uint32_t rspa_v1_abi_version(void);
rspa_v1_status rspa_v1_initialize(void);

/* Generate a fresh sender with its own 2^20-record budget. The caller supplies
   exactly 32 writable master bytes, owns the exported secret and must erase it.
   Import makes an independent read-only receiver from exactly 32 readable bytes.
   Each successful creation publishes one handle, released once with its matching
   free. Release NULL is allowed. All arguments must belong to this DLL instance. */
rspa_v1_status rspa_v1_sealer_generate(rspa_v1_sealer **out, uint8_t *master, size_t size);
rspa_v1_status rspa_v1_opener_import(rspa_v1_opener **out, const uint8_t *master, size_t size);
void rspa_v1_sealer_free(rspa_v1_sealer *handle);
void rspa_v1_opener_free(rspa_v1_opener *handle);

/* Use one sealer exclusively per call. One opener supports concurrent reads.
   Finish outstanding calls before freeing or unloading. Supply live buffers of
   the declared sizes. Only zero-length byte ranges may be NULL. Output ranges
   must be disjoint from inputs, handles and each other. Scalars need natural
   alignment. Inputs stay immutable throughout the call.
   Success writes the result prefix and its byte count. Errors preserve all
   caller outputs including the count. A short buffer consumes no seal slot.
   Internal invariant failure or process-level OOM can terminate the process. */
rspa_v1_status rspa_v1_seal(rspa_v1_sealer *handle, const uint8_t *aad, size_t aad_len,
    const uint8_t *plaintext, size_t plaintext_len, uint8_t *out, size_t capacity,
    size_t *written);
rspa_v1_status rspa_v1_open(const rspa_v1_opener *handle, const uint8_t *aad, size_t aad_len,
    const uint8_t *record, size_t record_len, uint8_t *out, size_t capacity,
    size_t *written);
#ifdef __cplusplus
}
#endif
#endif
