/* Provider-only Windows x64 seal/open benchmark. Public synthetic inputs. */
#include <sodium.h>
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned char message[65536], restored[65536], wire[65536+32], key[32];
static uint64_t counter;
static const unsigned char aad[32] = {1};

static double sample(size_t size, int aegis, int open, LARGE_INTEGER frequency) {
    unsigned char nonce[32] = {0};
    unsigned long long length = 0, clear = 0;
    LARGE_INTEGER start, end;
    size_t count = (8U << 20) / size;
    int rc;
    /* Decryption reopens one authentic record. Encryption uses a new nonce per operation. */
    nonce[31] = (unsigned char)aegis;
    ++counter;
    memcpy(nonce, &counter, sizeof counter);
    rc = aegis ? crypto_aead_aegis256_encrypt(wire,&length,message,size,aad,sizeof aad,NULL,nonce,key)
               : crypto_aead_xchacha20poly1305_ietf_encrypt(wire,&length,message,size,aad,sizeof aad,NULL,nonce,key);
    if (rc != 0) abort();
    QueryPerformanceCounter(&start);
    for (size_t i=0;i<count;i++) {
        if (open) {
            rc = aegis ? crypto_aead_aegis256_decrypt(restored,&clear,NULL,wire,length,aad,sizeof aad,nonce,key)
                       : crypto_aead_xchacha20poly1305_ietf_decrypt(restored,&clear,NULL,wire,length,aad,sizeof aad,nonce,key);
        } else {
            ++counter;
            memcpy(nonce,&counter,sizeof counter);
            rc = aegis ? crypto_aead_aegis256_encrypt(wire,&length,message,size,aad,sizeof aad,NULL,nonce,key)
                       : crypto_aead_xchacha20poly1305_ietf_encrypt(wire,&length,message,size,aad,sizeof aad,NULL,nonce,key);
        }
        if(rc != 0) abort();
    }
    QueryPerformanceCounter(&end);
    if(open && (clear!=size || memcmp(message,restored,size)!=0)) abort();
    return (double)(size*count)*frequency.QuadPart/((end.QuadPart-start.QuadPart)*1048576.0);
}

static int compare(const void *a,const void *b) {
    double x=*(const double*)a, y=*(const double*)b;
    return (x>y)-(x<y);
}

int main(void) {
    const size_t sizes[]={64,1024,16384,65536};
    LARGE_INTEGER frequency;
    if (sodium_init()<0 || !QueryPerformanceFrequency(&frequency)) return 1;
    printf("libsodium %s, AES-NI %d, AVX %d, median MiB/s over 7 batches of 8 MiB\n",
           sodium_version_string(), sodium_runtime_has_aesni(), sodium_runtime_has_avx());
    puts("bytes,operation,XChaCha20-Poly1305,AEGIS-256");
    randombytes_buf(key,sizeof key);
    randombytes_buf(message,sizeof message);
    for(size_t i=0;i<sizeof sizes/sizeof sizes[0];i++) for(int open=0;open<2;open++){
        double rates[2][7];
        for(int batch=-1;batch<7;batch++) for(int k=0;k<2;k++){
            int suite=(k+batch+1)%2;
            double rate=sample(sizes[i],suite,open,frequency);
            if(batch>=0) rates[suite][batch]=rate;
        }
        for(int k=0;k<2;k++) qsort(rates[k],7,sizeof(double),compare);
        printf("%zu,%s,%.1f,%.1f\n",sizes[i],open?"open":"seal",rates[0][3],rates[1][3]);
    }
    return 0;
}
