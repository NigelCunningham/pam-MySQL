#include "password.h"
#include "alloc.h"
#include <stdio.h>

extern pam_mysql_err_t pam_mysql_encrypt_password_noop(pam_mysql_ctx_t *ctx, const char *unencrypted, char *encrypted);
extern pam_mysql_err_t pam_mysql_encrypt_password_crypt(pam_mysql_ctx_t *ctx, const char *unencrypted, char *encrypted);
extern pam_mysql_err_t pam_mysql_encrypt_password_323(pam_mysql_ctx_t *ctx, const char *unencrypted, char *encrypted);
extern pam_mysql_err_t pam_mysql_encrypt_password_md5(pam_mysql_ctx_t *ctx, const char *unencrypted, char *encrypted);
extern pam_mysql_err_t pam_mysql_encrypt_password_sha1(pam_mysql_ctx_t *ctx, const char *unencrypted, char *encrypted);
extern pam_mysql_err_t pam_mysql_encrypt_password_drupal7(pam_mysql_ctx_t *ctx, const char *unencrypted, char *encrypted);
extern pam_mysql_err_t pam_mysql_encrypt_password_joomla15(pam_mysql_ctx_t *ctx, const char *unencrypted, char *encrypted);
extern pam_mysql_err_t pam_mysql_encrypt_password_ssha(pam_mysql_ctx_t *ctx, const char *unencrypted, char *encrypted);
extern pam_mysql_err_t pam_mysql_encrypt_password_sha512(pam_mysql_ctx_t *ctx, const char *unencrypted, char *encrypted);
extern pam_mysql_err_t pam_mysql_encrypt_password_sha256(pam_mysql_ctx_t *ctx, const char *unencrypted, char *encrypted);
extern pam_mysql_err_t pam_mysql_encrypt_password_blowfish(pam_mysql_ctx_t *ctx, const char *unencrypted, char *encrypted);

static void pam_mysql_free_encrypted_xallocd(char *buf) {
  char *p = buf - 1;
  while (*(++p)) *p = '\0';
  xfree(buf);
}

pam_mysql_password_encryption_t pam_mysql_password_plugins[] = {
  {0, "plain", 0, pam_mysql_encrypt_password_noop, NULL },
  {1, "crypt", 0, pam_mysql_encrypt_password_crypt, pam_mysql_free_encrypted_xallocd },
  {2, "323", 42, pam_mysql_encrypt_password_323, pam_mysql_free_encrypted_xallocd },
  {3, "md5", 33, pam_mysql_encrypt_password_md5, pam_mysql_free_encrypted_xallocd },
  {4, "sha1", 41, pam_mysql_encrypt_password_sha1, pam_mysql_free_encrypted_xallocd },
  {5, "drupal7", 128, pam_mysql_encrypt_password_drupal7, pam_mysql_free_encrypted_xallocd },
  {6, "joomla15", 0, pam_mysql_encrypt_password_joomla15, pam_mysql_free_encrypted_xallocd },
  {7, "ssha", 41, pam_mysql_encrypt_password_ssha, pam_mysql_free_encrypted_xallocd },
  {8, "sha512", 128, pam_mysql_encrypt_password_sha512, pam_mysql_free_encrypted_xallocd },
  {9, "sha256", 64, pam_mysql_encrypt_password_sha256, pam_mysql_free_encrypted_xallocd },
  {10, "blowfish", 60, pam_mysql_encrypt_password_crypt, pam_mysql_free_encrypted_xallocd },
};

long unsigned int pam_mysql_num_plugins(void)
{
  return (sizeof(pam_mysql_password_plugins) / sizeof(pam_mysql_password_encryption_t));
}
