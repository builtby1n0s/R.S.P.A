#include "rspa.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    rspa_v1_sealer *s = NULL;
    rspa_v1_opener *o = NULL;
    uint8_t master[32] = {0}, aad[] = {0, 1}, clear[] = {3, 0, 4};
    uint8_t wire[RSPA_V1_OVERHEAD + sizeof clear + 2], out[8];
    size_t size = 123, n = 321;
    assert(rspa_v1_abi_version() == RSPA_V1_ABI_VERSION);
    assert(rspa_v1_initialize() == RSPA_V1_OK && rspa_v1_initialize() == RSPA_V1_OK);
    assert(rspa_v1_sealer_generate(&s, master, 31) == RSPA_V1_ARGUMENT && s == NULL);
    assert(!rspa_v1_sealer_generate(&s, master, sizeof master));
    assert(!rspa_v1_opener_import(&o, master, sizeof master));
    assert(rspa_v1_memzero(master, sizeof master) == RSPA_V1_OK);
    for (size_t i = 0; i < sizeof master; ++i) assert(master[i] == 0);
    memset(wire, 0xa5, sizeof wire);
    assert(rspa_v1_seal(s, aad, 2, clear, 3, wire, 2, &size) == RSPA_V1_CAPACITY);
    assert(size == 123 && wire[0] == 0xa5);
    assert(!rspa_v1_seal(s, aad, 2, clear, 3, wire, sizeof wire, &size));
    assert(size == 76 && wire[0] == 3 && wire[76] == 0xa5 && wire[77] == 0xa5);
    memset(out, 0x5a, sizeof out);
    assert(rspa_v1_open(o, aad, 2, wire, size, out, 1, &n) == RSPA_V1_CAPACITY);
    assert(n == 321 && out[0] == 0x5a);
    assert(rspa_v1_open(o, aad, 2, wire, size, (uint8_t *)o, 3, &n) == RSPA_V1_ARGUMENT);
    assert(n == 321);
    assert(rspa_v1_open(o, aad, 2, wire, size, wire, size, &n) == RSPA_V1_ARGUMENT);
    assert(!rspa_v1_open(o, aad, 2, wire, size, out, sizeof out, &n));
    assert(n == 3 && !memcmp(out, clear, 3) && out[3] == 0x5a);
    wire[75] ^= 1;
    memset(out, 0x5a, sizeof out);
    n = 42;
    assert(rspa_v1_open(o, aad, 2, wire, size, out, sizeof out, &n) == RSPA_V1_INVALID_RECORD);
    for (size_t i = 0; i < sizeof out; ++i) assert(out[i] == 0x5a);
    assert(n == 42);
    assert(!rspa_v1_seal(s, NULL, 0, NULL, 0, wire, sizeof wire, &size));
    rspa_v1_sealer_free(s);
    assert(!rspa_v1_open(o, NULL, 0, wire, size, NULL, 0, &n) && !n);
    rspa_v1_opener_free(o);
    rspa_v1_opener_free(NULL);
    assert(rspa_v1_memzero(master, sizeof master) == RSPA_V1_OK);
    for (size_t i=0; i<sizeof master; ++i) assert(master[i] == 0);
    assert(rspa_v1_memzero(NULL, 0) == RSPA_V1_OK);
    assert(rspa_v1_memzero(NULL, 1) == RSPA_V1_ARGUMENT);
    puts("C ABI contract passed");
    return 0;
}
