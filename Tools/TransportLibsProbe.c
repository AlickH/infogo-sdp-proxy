#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>
#include <ngtcp2/ngtcp2.h>
#include <nghttp3/nghttp3.h>
#include <nghttp2/nghttp2.h>

int main(void) {
    const ngtcp2_info *tcp2 = ngtcp2_version(0);
    const nghttp3_info *http3 = nghttp3_version(0);
    const nghttp2_info *http2 = nghttp2_version(0);
    printf("ngtcp2  %s (%d)\n", tcp2->version_str, tcp2->version_num);
    printf("nghttp3 %s (%d)\n", http3->version_str, http3->version_num);
    printf("nghttp2 %s (%d)\n", http2->version_str, http2->version_num);

    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx || EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1 ||
        EVP_DigestUpdate(ctx, "probe", 5) != 1 ||
        EVP_DigestFinal_ex(ctx, digest, &len) != 1) {
        fprintf(stderr, "BoringSSL digest failed\n");
        return 1;
    }
    EVP_MD_CTX_free(ctx);
    printf("BoringSSL SHA-256 %u bytes: ", len);
    for (unsigned int i = 0; i < len; i++) printf("%02x", digest[i]);
    printf("\n");
    return 0;
}
