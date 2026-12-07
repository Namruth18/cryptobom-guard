#include <openssl/evp.h>
#include <openssl/md5.h>
#include <openssl/rc4.h>
#include <openssl/rsa.h>

void legacy(unsigned char *key) {
    const EVP_CIPHER *c = EVP_des_ede3_cbc();
    MD5_CTX ctx;
    MD5_Init(&ctx);
    RC4_KEY rk;
    RC4_set_key(&rk, 16, key);
    RSA *rsa = RSA_new();
    RSA_generate_key_ex(rsa, 1024, NULL, NULL);
}
