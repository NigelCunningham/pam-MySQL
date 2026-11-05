#include <openssl/crypto.h>
#include <stddef.h>
#include "logging.h"
#include "password.h"
#include "context.h"
#include "alloc.h"
#include "mysql.h"

#ifdef HAVE_OPENSSL_3
  #include <openssl/evp.h>
#else
  #include <openssl/sha.h>
#endif

/**
 * Calculate the SHA256 hash of input and return as a hex string.
 *
 * @param const char *d
 *   The input buffer location.
 * @param unsigned int sz
 *   The size of the input.
 * @param char *md
 *   A pointer to the output buffer (at least 65 bytes).
 */
void pam_mysql_sha256_data(const char *d, unsigned int sz, char *md)
{
  size_t i, j;

#ifdef HAVE_OPENSSL_3
  EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
  unsigned char buf[EVP_MAX_MD_SIZE];
  unsigned int buf_len = 0;

  if (mdctx == NULL) return;

  if (EVP_DigestInit_ex(mdctx, EVP_sha256(), NULL) &&
      EVP_DigestUpdate(mdctx, d, sz) &&
      EVP_DigestFinal_ex(mdctx, buf, &buf_len))
  {
    for (i = 0, j = 0; i < buf_len; i++, j += 2) {
      md[j + 0] = "0123456789abcdef"[(buf[i] >> 4) & 0x0F];
      md[j + 1] = "0123456789abcdef"[buf[i] & 0x0F];
    }
    md[j] = '\0';
  }
  EVP_MD_CTX_free(mdctx);

#else
  unsigned char buf[SHA256_DIGEST_LENGTH];

  SHA256((const unsigned char *)d, (size_t)sz, buf);

  for (i = 0, j = 0; i < SHA256_DIGEST_LENGTH; i++, j += 2) {
    md[j + 0] = "0123456789abcdef"[(buf[i] >> 4) & 0x0F];
    md[j + 1] = "0123456789abcdef"[buf[i] & 0x0F];
  }
  md[j] = '\0';
#endif
}

pam_mysql_err_t pam_mysql_encrypt_password_sha256(pam_mysql_ctx_t *ctx, const char *unencrypted, char *encrypted)
{
  (void) ctx;

  pam_mysql_sha256_data(unencrypted, strlen(unencrypted), encrypted);

  return PAM_MYSQL_ERR_SUCCESS;
}

