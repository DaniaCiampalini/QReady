#include <openssl/evp.h>
#include <openssl/rsa.h>

void keys(void) {
    RSA_generate_key_ex(rsa, 2048, e, NULL);
    EVP_PKEY *p = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)4096);
    EC_KEY *ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    const EVP_CIPHER *c = EVP_des_ede3_cbc();
    const EVP_MD *m = EVP_sha1();
    EVP_PKEY_CTX *kem = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL);
}
