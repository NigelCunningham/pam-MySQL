#include "src/os_dep.h"
#include "src/alloc.h"
#include "src/context.h"
#include "src/logging.h"
#include "src/strings.h"
#include "src/mysql.h"

pam_mysql_err_t pam_mysql_init_ctx(pam_mysql_ctx_t *ctx) {
  (void) ctx;

  return PAM_MYSQL_ERR_SUCCESS;
}

pam_mysql_ctx_t *mock_context;

void pam_mysql_set_mock_context(pam_mysql_ctx_t *context) {
  mock_context = context;
}

pam_mysql_err_t pam_mysql_retrieve_ctx(pam_mysql_ctx_t **pretval, pam_handle_t *pamh)
{
  (void) pretval;
  (void) pamh;

  *pretval = mock_context;
  return PAM_MYSQL_ERR_SUCCESS;
}

/**
 * Destroy the context data structure.
 *
 * @param pam_mysql_ctx_t *ctx
 *   A pointer to the context data structure.
 */
void pam_mysql_destroy_ctx(pam_mysql_ctx_t *ctx)
{
  if (ctx->verbose) {
    pam_mysql_syslog(LOG_AUTHPRIV | LOG_ERR, "pam_mysql_destroy_ctx() called.");
  }

  pam_mysql_close_db(ctx);

  xfree(ctx->host);
  ctx->host = NULL;

  xfree(ctx->where);
  ctx->where = NULL;

  xfree(ctx->db);
  ctx->db = NULL;

  xfree(ctx->user);
  ctx->user = NULL;

  xfree(ctx->passwd);
  ctx->passwd = NULL;

  xfree(ctx->table);
  ctx->table = NULL;

  xfree(ctx->update_table);
  ctx->update_table = NULL;

  xfree(ctx->usercolumn);
  ctx->usercolumn = NULL;

  xfree(ctx->passwdcolumn);
  ctx->passwdcolumn = NULL;

  xfree(ctx->statcolumn);
  ctx->statcolumn = NULL;

  xfree(ctx->select);
  ctx->select = NULL;

  xfree(ctx->logtable);
  ctx->logtable = NULL;

  xfree(ctx->logmsgcolumn);
  ctx->logmsgcolumn = NULL;

  xfree(ctx->logpidcolumn);
  ctx->logpidcolumn = NULL;

  xfree(ctx->logusercolumn);
  ctx->logusercolumn = NULL;

  xfree(ctx->loghostcolumn);
  ctx->loghostcolumn = NULL;

  xfree(ctx->logrhostcolumn);
  ctx->logrhostcolumn = NULL;

  xfree(ctx->logtimecolumn);
  ctx->logtimecolumn = NULL;

  xfree(ctx->config_file);
  ctx->config_file = NULL;

  xfree(ctx->my_host_info);
  ctx->my_host_info = NULL;

  xfree(ctx->ssl_mode);
  ctx->ssl_mode = NULL;

  xfree(ctx->ssl_cert);
  ctx->ssl_cert = NULL;

  xfree(ctx->ssl_key);
  ctx->ssl_key = NULL;

  xfree(ctx->ssl_ca);
  ctx->ssl_ca = NULL;

  xfree(ctx->ssl_capath);
  ctx->ssl_capath = NULL;

  xfree(ctx->ssl_cipher);
  ctx->ssl_cipher = NULL;
}

