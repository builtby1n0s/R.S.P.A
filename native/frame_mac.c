#include <sodium.h>

/* Sodium_Provider passes an opaque, 8-aligned 416-byte Ada array to the
   public streaming API. A provider ABI change must stop the build. */
_Static_assert(sizeof(crypto_auth_hmacsha512256_state) == 416, "HMAC state size");
_Static_assert(_Alignof(crypto_auth_hmacsha512256_state) == 8, "HMAC state alignment");
_Static_assert(crypto_auth_hmacsha512256_BYTES == 32, "HMAC tag size");
_Static_assert(crypto_auth_hmacsha512256_KEYBYTES == 32, "HMAC key size");
