#include <sodium.h>
#include <string.h>

/* RFC 4231 cases 6 and 7 use keys longer than the one-shot API's fixed key. */
int rspa_test_hmac(unsigned char tag[32], const char *msg, size_t length)
{
    crypto_auth_hmacsha512256_state state;
    unsigned char key[131];
    memset(key, 0xaa, sizeof key);
    int ok = crypto_auth_hmacsha512256_init(&state, key, sizeof key) == 0
          && crypto_auth_hmacsha512256_update(&state, (const unsigned char *) msg, length) == 0
          && crypto_auth_hmacsha512256_final(&state, tag) == 0;
    sodium_memzero(&state, sizeof state);
    return ok ? 0 : -1;
}
