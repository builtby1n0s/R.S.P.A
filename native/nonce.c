#include <stdint.h>
#include <sodium.h>

static int nonce_field(crypto_generichash_state *state, const unsigned char *data, uint32_t len)
{
    unsigned char prefix[4] = {(unsigned char)(len >> 24), (unsigned char)(len >> 16),
                               (unsigned char)(len >> 8), (unsigned char)len};
    return crypto_generichash_update(state, prefix, sizeof prefix) == 0 &&
           (len == 0 || crypto_generichash_update(state, data, len) == 0);
}

int rspa_nonce04(unsigned char out[24], const unsigned char key[32], const unsigned char slot[8],
                 const unsigned char random[24], const unsigned char *aad, uint32_t aad_len,
                 const unsigned char *message, uint32_t message_len)
{
    const unsigned char domain[] = "RSPNON04";
    crypto_generichash_state state;
    int ok = crypto_generichash_init(&state, key, 32, 24) == 0 &&
             nonce_field(&state, domain, sizeof domain - 1) &&
             nonce_field(&state, slot, 8) && nonce_field(&state, random, 24) &&
             nonce_field(&state, aad, aad_len) && nonce_field(&state, message, message_len) &&
             crypto_generichash_final(&state, out, 24) == 0;
    sodium_memzero(&state, sizeof state);
    sodium_stackzero(4096);
    return ok ? 0 : -1;
}
