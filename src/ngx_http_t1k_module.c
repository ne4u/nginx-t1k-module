/*
 * ngx_http_t1k_module.c
 *
 * Core module: directive parsing, config management, t1k_intercept /
 * tx_intercept phase handlers, foreach_server / foreach_server_include.
 */

#include "ngx_http_t1k_module.h"


/* ── Forward declarations ────────────────────────────────────────────────── */

static void  *ngx_http_t1k_create_loc_conf(ngx_conf_t *cf);
static char  *ngx_http_t1k_merge_loc_conf(ngx_conf_t *cf, void *parent,
                                           void *child);
static ngx_int_t  ngx_http_t1k_init(ngx_conf_t *cf);

/* directive set functions */
static char  *ngx_http_t1k_intercept(ngx_conf_t *cf, ngx_command_t *cmd,
                                      void *conf);
static char  *ngx_http_tx_intercept(ngx_conf_t *cf, ngx_command_t *cmd,
                                     void *conf);
static char  *ngx_http_t1k_pass_directive(ngx_conf_t *cf, ngx_command_t *cmd,
                                           void *conf);
static char  *ngx_http_tx_pass_directive(ngx_conf_t *cf, ngx_command_t *cmd,
                                          void *conf);
static char  *ngx_http_t1k_error_page(ngx_conf_t *cf, ngx_command_t *cmd,
                                       void *conf);
static char  *ngx_http_tx_error_page(ngx_conf_t *cf, ngx_command_t *cmd,
                                      void *conf);
static char  *ngx_http_t1k_next_upstream(ngx_conf_t *cf, ngx_command_t *cmd,
                                          void *conf);
static char  *ngx_http_tx_next_upstream(ngx_conf_t *cf, ngx_command_t *cmd,
                                         void *conf);
static char  *ngx_http_t1k_set_complex(ngx_conf_t *cf, ngx_command_t *cmd,
                                        void *conf);
static char  *ngx_http_foreach_server(ngx_conf_t *cf, ngx_command_t *cmd,
                                       void *conf);
static char  *ngx_http_foreach_server_include(ngx_conf_t *cf,
                                               ngx_command_t *cmd, void *conf);
static char  *ngx_http_t1k_extra_body_types(ngx_conf_t *cf,
                                              ngx_command_t *cmd, void *conf);

/* phase handlers */
static ngx_int_t  ngx_http_t1k_intercept_handler(ngx_http_request_t *r);

/* subrequest callbacks */
static ngx_int_t  ngx_http_t1k_subrequest_done(ngx_http_request_t *r,
                                                 void *data, ngx_int_t rc);


/* ── Helper: parse next-upstream flags ───────────────────────────────────── */

static ngx_conf_bitmask_t  ngx_http_t1k_next_upstream_masks[] = {
    { ngx_string("error"),            T1K_NEXT_UPSTREAM_ERROR            },
    { ngx_string("timeout"),          T1K_NEXT_UPSTREAM_TIMEOUT          },
    { ngx_string("invalid_response"), T1K_NEXT_UPSTREAM_INVALID_RESPONSE },
    { ngx_string("off"),              T1K_NEXT_UPSTREAM_OFF              },
    { ngx_null_string,                0                                  }
};


/* ── Directives ──────────────────────────────────────────────────────────── */

static ngx_command_t  ngx_http_t1k_commands[] = {

    /* ── Request detection ─────────────────────────────────────────────── */

    { ngx_string("t1k_intercept"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_t1k_intercept,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("t1k_error_page"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE2,
      ngx_http_t1k_error_page,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("t1k_pass"),
      NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_t1k_pass_directive,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("t1k_bind"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE12,
      ngx_conf_set_str_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_t1k_loc_conf_t, t1k_upstream) +
          offsetof(ngx_http_upstream_conf_t, local),
      NULL },

    { ngx_string("t1k_body_size"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_size_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_t1k_loc_conf_t, t1k_body_size),
      NULL },

    { ngx_string("t1k_buffer_size"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_size_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_t1k_loc_conf_t, t1k_buffer_size),
      NULL },

    { ngx_string("t1k_connect_timeout"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_msec_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_t1k_loc_conf_t, t1k_upstream) +
          offsetof(ngx_http_upstream_conf_t, connect_timeout),
      NULL },

    { ngx_string("t1k_send_timeout"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_msec_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_t1k_loc_conf_t, t1k_upstream) +
          offsetof(ngx_http_upstream_conf_t, send_timeout),
      NULL },

    { ngx_string("t1k_read_timeout"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_msec_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_t1k_loc_conf_t, t1k_upstream) +
          offsetof(ngx_http_upstream_conf_t, read_timeout),
      NULL },

    { ngx_string("t1k_next_upstream"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_1MORE,
      ngx_http_t1k_next_upstream,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    /* ── Response detection ─────────────────────────────────────────────── */

    { ngx_string("tx_intercept"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_tx_intercept,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("tx_error_page"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE2,
      ngx_http_tx_error_page,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("tx_pass"),
      NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_tx_pass_directive,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("tx_bind"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE12,
      ngx_conf_set_str_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_t1k_loc_conf_t, tx_upstream) +
          offsetof(ngx_http_upstream_conf_t, local),
      NULL },

    { ngx_string("tx_body_size"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_size_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_t1k_loc_conf_t, tx_body_size),
      NULL },

    { ngx_string("tx_buffer_size"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_size_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_t1k_loc_conf_t, tx_buffer_size),
      NULL },

    { ngx_string("tx_connect_timeout"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_msec_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_t1k_loc_conf_t, tx_upstream) +
          offsetof(ngx_http_upstream_conf_t, connect_timeout),
      NULL },

    { ngx_string("tx_send_timeout"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_msec_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_t1k_loc_conf_t, tx_upstream) +
          offsetof(ngx_http_upstream_conf_t, send_timeout),
      NULL },

    { ngx_string("tx_read_timeout"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_msec_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_t1k_loc_conf_t, tx_upstream) +
          offsetof(ngx_http_upstream_conf_t, read_timeout),
      NULL },

    { ngx_string("tx_next_upstream"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_1MORE,
      ngx_http_tx_next_upstream,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    /* ── Response modification ──────────────────────────────────────────── */

    { ngx_string("t1k_extra_header"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_t1k_loc_conf_t, t1k_extra_header),
      NULL },

    { ngx_string("t1k_extra_body"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_t1k_loc_conf_t, t1k_extra_body),
      NULL },

    { ngx_string("t1k_extra_body_types"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_1MORE,
      ngx_http_t1k_extra_body_types,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    /* ── Miscellaneous ──────────────────────────────────────────────────── */

    { ngx_string("t1k_ulog"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_num_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_t1k_loc_conf_t, t1k_ulog),
      NULL },

    { ngx_string("t1k_stat"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_num_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_t1k_loc_conf_t, t1k_stat),
      NULL },

    { ngx_string("t1k_src_ip"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_t1k_set_complex,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_t1k_loc_conf_t, t1k_src_ip),
      NULL },

    { ngx_string("t1k_src_port"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_t1k_set_complex,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_t1k_loc_conf_t, t1k_src_port),
      NULL },

    { ngx_string("t1k_dst_ip"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_t1k_set_complex,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_t1k_loc_conf_t, t1k_dst_ip),
      NULL },

    { ngx_string("t1k_dst_port"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_t1k_set_complex,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_t1k_loc_conf_t, t1k_dst_port),
      NULL },

    /* ── foreach_server ─────────────────────────────────────────────────── */

    { ngx_string("foreach_server"),
      NGX_HTTP_MAIN_CONF|NGX_CONF_BLOCK|NGX_CONF_NOARGS,
      ngx_http_foreach_server,
      0,
      0,
      NULL },

    { ngx_string("foreach_server_include"),
      NGX_HTTP_MAIN_CONF|NGX_CONF_TAKE1,
      ngx_http_foreach_server_include,
      0,
      0,
      NULL },

    ngx_null_command
};


/* ── Module context ──────────────────────────────────────────────────────── */

static ngx_http_module_t  ngx_http_t1k_module_ctx = {
    NULL,                               /* preconfiguration              */
    ngx_http_t1k_init,                  /* postconfiguration             */
    NULL,                               /* create main configuration     */
    NULL,                               /* init main configuration       */
    NULL,                               /* create server configuration   */
    NULL,                               /* merge server configuration    */
    ngx_http_t1k_create_loc_conf,       /* create location configuration */
    ngx_http_t1k_merge_loc_conf         /* merge location configuration  */
};


/* ── Module definition ───────────────────────────────────────────────────── */

ngx_module_t  ngx_http_t1k_module = {
    NGX_MODULE_V1,
    &ngx_http_t1k_module_ctx,
    ngx_http_t1k_commands,
    NGX_HTTP_MODULE,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    NGX_MODULE_V1_PADDING
};


/* ── Config: create ──────────────────────────────────────────────────────── */

static void *
ngx_http_t1k_create_loc_conf(ngx_conf_t *cf)
{
    ngx_http_t1k_loc_conf_t  *lcf;

    lcf = ngx_pcalloc(cf->pool, sizeof(ngx_http_t1k_loc_conf_t));
    if (lcf == NULL) {
        return NULL;
    }

    /* request detection defaults */
    lcf->t1k_intercept_set     = NGX_CONF_UNSET;
    lcf->t1k_error_status      = NGX_CONF_UNSET;
    lcf->t1k_pass_set          = NGX_CONF_UNSET;
    lcf->t1k_body_size         = NGX_CONF_UNSET_SIZE;
    lcf->t1k_buffer_size       = NGX_CONF_UNSET_SIZE;
    lcf->t1k_next_upstream     = NGX_CONF_UNSET_UINT;

    lcf->t1k_upstream.connect_timeout = NGX_CONF_UNSET_MSEC;
    lcf->t1k_upstream.send_timeout    = NGX_CONF_UNSET_MSEC;
    lcf->t1k_upstream.read_timeout    = NGX_CONF_UNSET_MSEC;

    /* response detection defaults */
    lcf->tx_intercept_set      = NGX_CONF_UNSET;
    lcf->tx_error_status       = NGX_CONF_UNSET;
    lcf->tx_pass_set           = NGX_CONF_UNSET;
    lcf->tx_body_size          = NGX_CONF_UNSET_SIZE;
    lcf->tx_buffer_size        = NGX_CONF_UNSET_SIZE;
    lcf->tx_next_upstream      = NGX_CONF_UNSET_UINT;

    lcf->tx_upstream.connect_timeout = NGX_CONF_UNSET_MSEC;
    lcf->tx_upstream.send_timeout    = NGX_CONF_UNSET_MSEC;
    lcf->tx_upstream.read_timeout    = NGX_CONF_UNSET_MSEC;

    /* response modification */
    lcf->t1k_extra_header  = NGX_CONF_UNSET;
    lcf->t1k_extra_body    = NGX_CONF_UNSET;

    /* misc */
    lcf->t1k_ulog = NGX_CONF_UNSET;
    lcf->t1k_stat = NGX_CONF_UNSET;

    return lcf;
}


/* ── Config: merge ───────────────────────────────────────────────────────── */

static char *
ngx_http_t1k_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_http_t1k_loc_conf_t  *prev = parent;
    ngx_http_t1k_loc_conf_t  *conf = child;

    /* request detection */
    if (!conf->t1k_intercept_set) {
        conf->t1k_intercept     = prev->t1k_intercept;
        conf->t1k_intercept_set = prev->t1k_intercept_set;
    }
    ngx_conf_merge_value(conf->t1k_error_status, prev->t1k_error_status,
                         NGX_HTTP_FORBIDDEN);
    ngx_conf_merge_str_value(conf->t1k_error_page, prev->t1k_error_page, "");
    ngx_conf_merge_size_value(conf->t1k_body_size,   prev->t1k_body_size,   0);
    ngx_conf_merge_size_value(conf->t1k_buffer_size, prev->t1k_buffer_size,
                              (size_t) ngx_pagesize);
    ngx_conf_merge_uint_value(conf->t1k_next_upstream, prev->t1k_next_upstream,
                              T1K_NEXT_UPSTREAM_ERROR|T1K_NEXT_UPSTREAM_TIMEOUT);

    ngx_conf_merge_msec_value(conf->t1k_upstream.connect_timeout,
                              prev->t1k_upstream.connect_timeout, 10000);
    ngx_conf_merge_msec_value(conf->t1k_upstream.send_timeout,
                              prev->t1k_upstream.send_timeout, 10000);
    ngx_conf_merge_msec_value(conf->t1k_upstream.read_timeout,
                              prev->t1k_upstream.read_timeout, 10000);

    /* response detection */
    if (!conf->tx_intercept_set) {
        conf->tx_intercept     = prev->tx_intercept;
        conf->tx_intercept_set = prev->tx_intercept_set;
    }
    ngx_conf_merge_value(conf->tx_error_status, prev->tx_error_status,
                         NGX_HTTP_FORBIDDEN);
    ngx_conf_merge_str_value(conf->tx_error_page, prev->tx_error_page, "");
    ngx_conf_merge_size_value(conf->tx_body_size,   prev->tx_body_size,   4096);
    ngx_conf_merge_size_value(conf->tx_buffer_size, prev->tx_buffer_size,
                              (size_t) ngx_pagesize);
    ngx_conf_merge_uint_value(conf->tx_next_upstream, prev->tx_next_upstream,
                              T1K_NEXT_UPSTREAM_ERROR|T1K_NEXT_UPSTREAM_TIMEOUT);

    ngx_conf_merge_msec_value(conf->tx_upstream.connect_timeout,
                              prev->tx_upstream.connect_timeout, 10000);
    ngx_conf_merge_msec_value(conf->tx_upstream.send_timeout,
                              prev->tx_upstream.send_timeout, 10000);
    ngx_conf_merge_msec_value(conf->tx_upstream.read_timeout,
                              prev->tx_upstream.read_timeout, 10000);

    /* response modification */
    ngx_conf_merge_value(conf->t1k_extra_header, prev->t1k_extra_header, 0);
    ngx_conf_merge_value(conf->t1k_extra_body,   prev->t1k_extra_body,   0);

    if (conf->t1k_extra_body_types == NULL) {
        conf->t1k_extra_body_types = prev->t1k_extra_body_types;
    }

    /* misc */
    ngx_conf_merge_value(conf->t1k_ulog, prev->t1k_ulog, 0);
    ngx_conf_merge_value(conf->t1k_stat, prev->t1k_stat, 0);

    if (conf->t1k_src_ip   == NULL) { conf->t1k_src_ip   = prev->t1k_src_ip;   }
    if (conf->t1k_src_port == NULL) { conf->t1k_src_port = prev->t1k_src_port; }
    if (conf->t1k_dst_ip   == NULL) { conf->t1k_dst_ip   = prev->t1k_dst_ip;   }
    if (conf->t1k_dst_port == NULL) { conf->t1k_dst_port = prev->t1k_dst_port; }

    return NGX_CONF_OK;
}


/* ── postconfiguration: register phase handlers and filters ──────────────── */

static ngx_int_t
ngx_http_t1k_init(ngx_conf_t *cf)
{
    ngx_http_handler_pt         *h;
    ngx_http_core_main_conf_t   *cmcf;

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);

    /* t1k_intercept runs in ACCESS phase */
    h = ngx_array_push(&cmcf->phases[NGX_HTTP_ACCESS_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }
    *h = ngx_http_t1k_intercept_handler;

    /* tx_intercept header/body filters are installed by
     * ngx_http_t1k_filter_module's postconfiguration (ngx_http_t1k_filter.c). */

    return NGX_OK;
}


/* ── Directive: t1k_intercept ────────────────────────────────────────────── */

static char *
ngx_http_t1k_intercept(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_t1k_loc_conf_t  *lcf = conf;
    ngx_str_t                *value;

    value = cf->args->elts;

    if (ngx_strcmp(value[1].data, "off") == 0) {
        lcf->t1k_intercept_set = 0;
        lcf->t1k_intercept.len  = 0;
        lcf->t1k_intercept.data = NULL;
        return NGX_CONF_OK;
    }

    lcf->t1k_intercept     = value[1];
    lcf->t1k_intercept_set = 1;
    return NGX_CONF_OK;
}


/* ── Directive: tx_intercept ─────────────────────────────────────────────── */

static char *
ngx_http_tx_intercept(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_t1k_loc_conf_t  *lcf = conf;
    ngx_str_t                *value;

    value = cf->args->elts;

    if (ngx_strcmp(value[1].data, "off") == 0) {
        lcf->tx_intercept_set = 0;
        lcf->tx_intercept.len  = 0;
        lcf->tx_intercept.data = NULL;
        return NGX_CONF_OK;
    }

    lcf->tx_intercept     = value[1];
    lcf->tx_intercept_set = 1;
    return NGX_CONF_OK;
}


/* ── Directive: t1k_pass ─────────────────────────────────────────────────── */

static char *
ngx_http_t1k_pass_directive(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_t1k_loc_conf_t   *lcf = conf;
    ngx_http_core_loc_conf_t  *clcf;
    ngx_str_t                 *value;
    ngx_url_t                  u;

    if (lcf->t1k_pass_set == 1) {
        return "is duplicate";
    }

    value = cf->args->elts;

    ngx_memzero(&u, sizeof(ngx_url_t));
    u.url       = value[1];
    u.no_resolve = 0;

    if (ngx_parse_url(cf->pool, &u) != NGX_OK) {
        if (u.err) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "t1k_pass: \"%V\" %s", &u.url, u.err);
        }
        return NGX_CONF_ERROR;
    }

    lcf->t1k_upstream.upstream = u.upstream;

    if (lcf->t1k_upstream.upstream == NULL) {
        /* direct IP:port — build a synthetic upstream */
        ngx_memzero(&lcf->t1k_upstream, sizeof(ngx_http_upstream_conf_t));
        lcf->t1k_upstream.upstream = ngx_pcalloc(cf->pool,
                                        sizeof(ngx_http_upstream_t));
        if (lcf->t1k_upstream.upstream == NULL) {
            return NGX_CONF_ERROR;
        }
        /* store raw address for later connect */
        lcf->t1k_upstream.upstream->peer.data = ngx_pcalloc(cf->pool,
                                                    sizeof(ngx_addr_t));
        if (lcf->t1k_upstream.upstream->peer.data == NULL) {
            return NGX_CONF_ERROR;
        }
        {
            ngx_addr_t *addr = lcf->t1k_upstream.upstream->peer.data;
            if (u.naddrs == 0) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "t1k_pass: no addresses resolved for \"%V\"",
                                   &value[1]);
                return NGX_CONF_ERROR;
            }
            *addr = u.addrs[0];
        }
    }

    /* install t1k_pass as content handler for this location */
    clcf = ngx_http_conf_get_module_loc_conf(cf, ngx_http_core_module);
    clcf->handler = ngx_http_t1k_pass_handler;

    lcf->t1k_pass_set = 1;
    return NGX_CONF_OK;
}


/* ── Directive: tx_pass ──────────────────────────────────────────────────── */

static char *
ngx_http_tx_pass_directive(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_t1k_loc_conf_t   *lcf = conf;
    ngx_http_core_loc_conf_t  *clcf;
    ngx_str_t                 *value;
    ngx_url_t                  u;

    if (lcf->tx_pass_set == 1) {
        return "is duplicate";
    }

    value = cf->args->elts;

    ngx_memzero(&u, sizeof(ngx_url_t));
    u.url        = value[1];
    u.no_resolve = 0;

    if (ngx_parse_url(cf->pool, &u) != NGX_OK) {
        if (u.err) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "tx_pass: \"%V\" %s", &u.url, u.err);
        }
        return NGX_CONF_ERROR;
    }

    lcf->tx_upstream.upstream = u.upstream;

    if (lcf->tx_upstream.upstream == NULL) {
        ngx_memzero(&lcf->tx_upstream, sizeof(ngx_http_upstream_conf_t));
        lcf->tx_upstream.upstream = ngx_pcalloc(cf->pool,
                                       sizeof(ngx_http_upstream_t));
        if (lcf->tx_upstream.upstream == NULL) {
            return NGX_CONF_ERROR;
        }
        lcf->tx_upstream.upstream->peer.data = ngx_pcalloc(cf->pool,
                                                  sizeof(ngx_addr_t));
        if (lcf->tx_upstream.upstream->peer.data == NULL) {
            return NGX_CONF_ERROR;
        }
        if (u.naddrs > 0) {
            ngx_addr_t *addr = lcf->tx_upstream.upstream->peer.data;
            *addr = u.addrs[0];
        }
    }

    clcf = ngx_http_conf_get_module_loc_conf(cf, ngx_http_core_module);
    clcf->handler = ngx_http_tx_pass_handler;

    lcf->tx_pass_set = 1;
    return NGX_CONF_OK;
}


/* ── Directive: t1k_error_page ───────────────────────────────────────────── */

static char *
ngx_http_t1k_error_page(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_t1k_loc_conf_t  *lcf = conf;
    ngx_str_t                *value;
    ngx_int_t                 status;

    value = cf->args->elts;

    status = ngx_atoi(value[1].data, value[1].len);
    if (status == NGX_ERROR || status < 200 || status > 599) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "t1k_error_page: invalid status code \"%V\"",
                           &value[1]);
        return NGX_CONF_ERROR;
    }

    lcf->t1k_error_status = status;
    lcf->t1k_error_page   = value[2];
    return NGX_CONF_OK;
}


/* ── Directive: tx_error_page ────────────────────────────────────────────── */

static char *
ngx_http_tx_error_page(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_t1k_loc_conf_t  *lcf = conf;
    ngx_str_t                *value;
    ngx_int_t                 status;

    value = cf->args->elts;

    status = ngx_atoi(value[1].data, value[1].len);
    if (status == NGX_ERROR || status < 200 || status > 599) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "tx_error_page: invalid status code \"%V\"",
                           &value[1]);
        return NGX_CONF_ERROR;
    }

    lcf->tx_error_status = status;
    lcf->tx_error_page   = value[2];
    return NGX_CONF_OK;
}


/* ── Directive: t1k_next_upstream ────────────────────────────────────────── */

static char *
ngx_http_t1k_next_upstream(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_t1k_loc_conf_t  *lcf = conf;
    ngx_str_t                *value;
    ngx_uint_t                i, flags;

    value = cf->args->elts;
    flags = 0;

    for (i = 1; i < cf->args->nelts; i++) {
        ngx_uint_t  j;
        for (j = 0; ngx_http_t1k_next_upstream_masks[j].name.len; j++) {
            if (ngx_strcasecmp(value[i].data,
                    ngx_http_t1k_next_upstream_masks[j].name.data) == 0)
            {
                flags |= ngx_http_t1k_next_upstream_masks[j].mask;
                break;
            }
        }
        if (!ngx_http_t1k_next_upstream_masks[j].name.len) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "t1k_next_upstream: invalid keyword \"%V\"",
                               &value[i]);
            return NGX_CONF_ERROR;
        }
    }

    if ((flags & T1K_NEXT_UPSTREAM_OFF) && flags != T1K_NEXT_UPSTREAM_OFF) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "t1k_next_upstream: \"off\" cannot be combined");
        return NGX_CONF_ERROR;
    }

    lcf->t1k_next_upstream = flags;
    return NGX_CONF_OK;
}


/* ── Directive: tx_next_upstream ─────────────────────────────────────────── */

static char *
ngx_http_tx_next_upstream(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_t1k_loc_conf_t  *lcf = conf;
    ngx_str_t                *value;
    ngx_uint_t                i, flags;

    value = cf->args->elts;
    flags = 0;

    for (i = 1; i < cf->args->nelts; i++) {
        ngx_uint_t  j;
        for (j = 0; ngx_http_t1k_next_upstream_masks[j].name.len; j++) {
            if (ngx_strcasecmp(value[i].data,
                    ngx_http_t1k_next_upstream_masks[j].name.data) == 0)
            {
                flags |= ngx_http_t1k_next_upstream_masks[j].mask;
                break;
            }
        }
        if (!ngx_http_t1k_next_upstream_masks[j].name.len) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "tx_next_upstream: invalid keyword \"%V\"",
                               &value[i]);
            return NGX_CONF_ERROR;
        }
    }

    if ((flags & T1K_NEXT_UPSTREAM_OFF) && flags != T1K_NEXT_UPSTREAM_OFF) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "tx_next_upstream: \"off\" cannot be combined");
        return NGX_CONF_ERROR;
    }

    lcf->tx_next_upstream = flags;
    return NGX_CONF_OK;
}


/* ── Directive: t1k_src_ip / t1k_src_port / t1k_dst_ip / t1k_dst_port ───── */

static char *
ngx_http_t1k_set_complex(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    char                          *p = conf;
    ngx_str_t                     *value;
    ngx_http_complex_value_t     **cv;
    ngx_http_compile_complex_value_t  ccv;

    cv = (ngx_http_complex_value_t **)(p + cmd->offset);
    if (*cv != NULL) {
        return "is duplicate";
    }

    value = cf->args->elts;

    *cv = ngx_palloc(cf->pool, sizeof(ngx_http_complex_value_t));
    if (*cv == NULL) {
        return NGX_CONF_ERROR;
    }

    ngx_memzero(&ccv, sizeof(ngx_http_compile_complex_value_t));
    ccv.cf         = cf;
    ccv.value      = &value[1];
    ccv.complex_value = *cv;

    if (ngx_http_compile_complex_value(&ccv) != NGX_OK) {
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;
}


/* ── Directive: t1k_extra_body_types ─────────────────────────────────────── */

static char *
ngx_http_t1k_extra_body_types(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_t1k_loc_conf_t  *lcf = conf;
    ngx_str_t                *value;
    ngx_str_t                *type;
    ngx_uint_t                i;

    if (lcf->t1k_extra_body_types == NULL) {
        lcf->t1k_extra_body_types = ngx_array_create(cf->pool, 4,
                                                      sizeof(ngx_str_t));
        if (lcf->t1k_extra_body_types == NULL) {
            return NGX_CONF_ERROR;
        }
    }

    value = cf->args->elts;
    for (i = 1; i < cf->args->nelts; i++) {
        type = ngx_array_push(lcf->t1k_extra_body_types);
        if (type == NULL) {
            return NGX_CONF_ERROR;
        }
        *type = value[i];
    }

    return NGX_CONF_OK;
}


/* ── foreach_server helpers ──────────────────────────────────────────────── */

/*
 * ngx_http_foreach_server_apply
 *
 * Re-parse a block of directives in the context of each server that has
 * already been parsed.  We use ngx_conf_parse with a fake NGX_CONF_BLOCK
 * so that nginx treats the body as a server-level block.
 */
static char *
ngx_http_foreach_server_apply(ngx_conf_t *cf, ngx_str_t *body)
{
    ngx_http_core_main_conf_t  *cmcf;
    ngx_http_conf_ctx_t        *ctx;
    ngx_http_core_srv_conf_t  **cscfp;
    ngx_uint_t                  i;
    ngx_conf_t                  save;
    char                       *rv;
    ngx_buf_t                   b;
    ngx_str_t                   file = ngx_string("foreach_server");

    cmcf  = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);
    cscfp = cmcf->servers.elts;

    for (i = 0; i < cmcf->servers.nelts; i++) {
        ctx = cscfp[i]->ctx;

        ngx_memzero(&b, sizeof(ngx_buf_t));
        b.start = b.pos = body->data;
        b.end   = b.last = body->data + body->len;
        b.temporary = 1;

        save = *cf;
        cf->ctx    = ctx;
        cf->module_type = NGX_HTTP_MODULE;
        cf->cmd_type    = NGX_HTTP_SRV_CONF;

        rv = ngx_conf_parse(cf, NULL);

        *cf = save;

        if (rv != NGX_CONF_OK) {
            return rv;
        }
    }

    return NGX_CONF_OK;
}


/* ── Directive: foreach_server ───────────────────────────────────────────── */

static char *
ngx_http_foreach_server(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_str_t  *body;

    /* The block body is stored in cf->args elts[0] after NGX_CONF_BLOCK parse.
     * We record the current parse position and delegate. */
    body = cf->args->elts;

    return ngx_http_foreach_server_apply(cf, body);
}


/* ── Directive: foreach_server_include ───────────────────────────────────── */

static char *
ngx_http_foreach_server_include(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_str_t    *value;
    ngx_str_t     path;
    ngx_str_t     body;
    ngx_file_t    file;
    off_t         size;
    ssize_t       n;
    u_char       *buf;

    value = cf->args->elts;
    path  = value[1];

    /* resolve relative path */
    if (ngx_conf_full_name(cf->cycle, &path, 1) != NGX_OK) {
        return NGX_CONF_ERROR;
    }

    ngx_memzero(&file, sizeof(ngx_file_t));
    file.name = path;
    file.log  = cf->log;

    file.fd = ngx_open_file(path.data, NGX_FILE_RDONLY, NGX_FILE_OPEN, 0);
    if (file.fd == NGX_INVALID_FILE) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, ngx_errno,
                           "foreach_server_include: "
                           ngx_open_file_n " \"%V\" failed", &path);
        return NGX_CONF_ERROR;
    }

    if (ngx_fd_info(file.fd, &file.info) == NGX_FILE_ERROR) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, ngx_errno,
                           "foreach_server_include: "
                           ngx_fd_info_n " \"%V\" failed", &path);
        ngx_close_file(file.fd);
        return NGX_CONF_ERROR;
    }

    size = ngx_file_size(&file.info);
    buf  = ngx_palloc(cf->pool, (size_t) size + 1);
    if (buf == NULL) {
        ngx_close_file(file.fd);
        return NGX_CONF_ERROR;
    }

    n = ngx_read_file(&file, buf, (size_t) size, 0);
    ngx_close_file(file.fd);

    if (n == NGX_ERROR) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, ngx_errno,
                           "foreach_server_include: "
                           ngx_read_file_n " \"%V\" failed", &path);
        return NGX_CONF_ERROR;
    }

    buf[n] = '\0';
    body.data = buf;
    body.len  = (size_t) n;

    return ngx_http_foreach_server_apply(cf, &body);
}


/* ── Phase handler: t1k_intercept ────────────────────────────────────────── */

static ngx_int_t
ngx_http_t1k_intercept_handler(ngx_http_request_t *r)
{
    ngx_http_t1k_loc_conf_t   *lcf;
    ngx_http_t1k_ctx_t        *ctx;
    ngx_http_request_t        *sr;
    ngx_http_post_subrequest_t *ps;
    ngx_int_t                  rc;

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_t1k_module);

    if (!lcf->t1k_intercept_set || lcf->t1k_intercept.len == 0) {
        return NGX_DECLINED;
    }

    /* subrequests don't re-enter this handler */
    if (r != r->main) {
        return NGX_DECLINED;
    }

    ctx = ngx_http_get_module_ctx(r, ngx_http_t1k_module);

    if (ctx != NULL) {
        if (!ctx->req_done) {
            /* subrequest still running */
            return NGX_DONE;
        }

        /* subrequest completed — evaluate result */
        if (ctx->req_blocked) {
            ngx_int_t  status = ctx->req_status
                              ? ctx->req_status
                              : lcf->t1k_error_status;

            if (lcf->t1k_error_page.len
                && ngx_strcmp(lcf->t1k_error_page.data, "default") != 0)
            {
                /* internal redirect to error page location */
                r->write_event_handler = ngx_http_request_empty_handler;
                return ngx_http_internal_redirect(r,
                                                  &lcf->t1k_error_page, NULL);
            }

            return status;
        }

        return NGX_DECLINED; /* pass */
    }

    /* first time — set up context and fire subrequest */
    ctx = ngx_pcalloc(r->pool, sizeof(ngx_http_t1k_ctx_t));
    if (ctx == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    ngx_http_set_ctx(r, ctx, ngx_http_t1k_module);

    ps = ngx_palloc(r->pool, sizeof(ngx_http_post_subrequest_t));
    if (ps == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    ps->handler = ngx_http_t1k_subrequest_done;
    ps->data    = ctx;

    rc = ngx_http_subrequest(r, &lcf->t1k_intercept, NULL, &sr,
                             ps, NGX_HTTP_SUBREQUEST_WAITED);
    if (rc == NGX_ERROR) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    /* subrequest should not send output */
    sr->header_only = 1;
    ctx->subrequest = sr;

    return NGX_DONE;
}


/* ── Subrequest done callback: t1k ───────────────────────────────────────── */

static ngx_int_t
ngx_http_t1k_subrequest_done(ngx_http_request_t *r, void *data, ngx_int_t rc)
{
    ngx_http_t1k_ctx_t  *ctx = data;

    ctx->req_done = 1;

    if (rc == NGX_ERROR || rc >= NGX_HTTP_SPECIAL_RESPONSE) {
        /* upstream error: mark as blocked or pass based on next_upstream */
        ngx_http_t1k_loc_conf_t  *lcf;
        lcf = ngx_http_get_module_loc_conf(r->main, ngx_http_t1k_module);

        if (lcf->t1k_next_upstream & T1K_NEXT_UPSTREAM_OFF) {
            ctx->req_blocked = 1;
        } else if ((rc == NGX_HTTP_GATEWAY_TIME_OUT
                    && (lcf->t1k_next_upstream & T1K_NEXT_UPSTREAM_TIMEOUT))
                   || (lcf->t1k_next_upstream & T1K_NEXT_UPSTREAM_ERROR))
        {
            /* pass through on error/timeout */
            ctx->req_blocked = 0;
        } else {
            ctx->req_blocked = 1;
        }
    }
    /* ctx->req_blocked and ctx->req_status already set by t1k_pass handler */

    /* wake up the main request */
    ngx_http_core_run_phases(r->main);

    return NGX_OK;
}


