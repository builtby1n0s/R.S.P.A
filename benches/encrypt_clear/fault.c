/* Test-only linker wrapper for partial native writes. */
#include <stdlib.h>
int input_size(void) { return atoi(getenv("RSPA_PROBE_SIZE")); }
int repetitions(void) { return atoi(getenv("RSPA_PROBE_ITERATIONS")); }
static int mode;
void set_fault(int value) { mode = value; }
int __real_crypto_aead_xchacha20poly1305_ietf_encrypt(
    unsigned char *, unsigned long long *, const unsigned char *, unsigned long long,
    const unsigned char *, unsigned long long, const unsigned char *, const unsigned char *,
    const unsigned char *);
int __wrap_crypto_aead_xchacha20poly1305_ietf_encrypt(
    unsigned char *c, unsigned long long *written, const unsigned char *m, unsigned long long n,
    const unsigned char *ad, unsigned long long alen, const unsigned char *secret,
    const unsigned char *iv, const unsigned char *key)
{
    if (mode) {
        c[0] = 0xcc;
        *written = mode == 3 ? n + 17 : 1;
        return mode == 1 ? -1 : 0;
    }
    return __real_crypto_aead_xchacha20poly1305_ietf_encrypt(c, written, m, n, ad, alen,
                                                            secret, iv, key);
}
