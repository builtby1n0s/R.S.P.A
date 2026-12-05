/* GNAT 15.2 argv.o and env.o import the address of the live CRT environment
 * variable. UCRT exports an accessor for that same address. Bind the import
 * slot before any call into the Ada binder and retain UCRT's own updates. */
#include <stdlib.h>
#ifdef _UCRT
char ***__imp__environ;
static void __attribute__((constructor(102))) bind_gnat_environment(void)
{
    __imp__environ = __p__environ();
    if (!__imp__environ) abort();
}
#endif
