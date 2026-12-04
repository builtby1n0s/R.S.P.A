#include <sodium.h>

/* Prefixes come from SPARK's BE32. All calls use the pinned provider's real
   state type, and only its 32-byte truncated streaming interface. */
int rspa_frame_mac(unsigned char tag[32], const unsigned char key[32],
                   const unsigned char h_prefix[4], const unsigned char *h, size_t h_len,
                   const unsigned char c_prefix[4], const unsigned char *combined, size_t c_len,
                   const unsigned char t_prefix[4])
{
    crypto_auth_hmacsha512256_state state;
    int ok = crypto_auth_hmacsha512256_init(&state, key, 32) == 0
        && crypto_auth_hmacsha512256_update(&state, h_prefix, 4) == 0
        && crypto_auth_hmacsha512256_update(&state, h, h_len) == 0
        && crypto_auth_hmacsha512256_update(&state, c_prefix, 4) == 0
        && crypto_auth_hmacsha512256_update(&state, combined, c_len) == 0
        && crypto_auth_hmacsha512256_update(&state, t_prefix, 4) == 0
        && crypto_auth_hmacsha512256_update(&state, combined + c_len, 16) == 0
        && crypto_auth_hmacsha512256_final(&state, tag) == 0;
    sodium_memzero(&state, sizeof state);
    return ok ? 0 : -1;
}
