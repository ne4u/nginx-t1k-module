/*
 * ngx_http_t1k_filter.c
 *
 * Header and body filter chain entries for:
 *
 *   • tx_intercept  – sends upstream response to detection service before
 *                     forwarding to the client; if blocked, replaces it with
 *                     the configured error page.
 *
 *   • t1k_extra_header – inserts headers returned by the detection service
 *                        into the response header.
 *
 *   • t1k_extra_body   – appends a body snippet returned by the detection
 *                        service to the response body (for allowed content
 *                        types only).
 *
 * This file registers itself via a separate module context so that it can
 * install its own header/body filter at postconfiguration time.  It shares
 * ngx_http_t1k_module's per-location configuration and per-request context.
 */

#include "ngx_http_t1k_module.h"


/* ── Filter chain next pointers ──────────────────────────────────────────── */

static ngx_http_output_header_filter_pt  ngx_http_next_header_filter;
static ngx_http_output_body_filter_pt    ngx_http_next_body_filter;


/* ── Forward declarations ────────────────────────────────────────────────── */

static ngx_int_t  ngx_http_t1k_filter_init(ngx_conf_t *cf);
static ngx_int_t  ngx_http_t1k_header_filter_impl(ngx_http_request_t *r);
static ngx_int_t  ngx_http_t1k_body_filter_impl(ngx_http_request_t *r,
                                                  ngx_chain_t *in);

/* forward declaration for use as subrequest callback */
ngx_int_t  ngx_http_t1k_rsp_subrequest_done(ngx_http_request_t *r,
                                              void *data, ngx_int_t rc);


/* ── Module context ──────────────────────────────────────────────────────── */

static ngx_http_module_t  ngx_http_t1k_filter_module_ctx = {
    NULL,                            /* preconfiguration  */
    ngx_http_t1k_filter_init,        /* postconfiguration */
    NULL, NULL, NULL, NULL, NULL, NULL
};


/* ── Module definition ───────────────────────────────────────────────────── */

/*
 * This is a companion module that installs the filter chain.  It uses an
 * empty command table and no loc_conf of its own — all configuration is
 * read from ngx_http_t1k_module's loc_conf.
 */
static ngx_command_t  ngx_http_t1k_filter_commands[] = { ngx_null_command };

extern ngx_module_t  ngx_http_t1k_filter_module;

ngx_module_t  ngx_http_t1k_filter_module = {
    NGX_MODULE_V1,
    &ngx_http_t1k_filter_module_ctx,
    ngx_http_t1k_filter_commands,
    NGX_HTTP_MODULE,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    NGX_MODULE_V1_PADDING
};


/* ── Exported symbols referenced from ngx_http_t1k_module.h ─────────────── */

ngx_int_t
ngx_http_t1k_header_filter(ngx_http_request_t *r)
{
    return ngx_http_t1k_header_filter_impl(r);
}

ngx_int_t
ngx_http_t1k_body_filter(ngx_http_request_t *r, ngx_chain_t *in)
{
    return ngx_http_t1k_body_filter_impl(r, in);
}


/* ── postconfiguration: install filters ──────────────────────────────────── */

static ngx_int_t
ngx_http_t1k_filter_init(ngx_conf_t *cf)
{
    ngx_http_next_header_filter = ngx_http_top_header_filter;
    ngx_http_top_header_filter  = ngx_http_t1k_header_filter_impl;

    ngx_http_next_body_filter = ngx_http_top_body_filter;
    ngx_http_top_body_filter  = ngx_http_t1k_body_filter_impl;

    return NGX_OK;
}


/* ── Helper: parse "Key: Value\r\n" block and inject into r->headers_out ─── */

static void
ngx_http_t1k_inject_headers(ngx_http_request_t *r, ngx_str_t *hdr_block)
{
    u_char          *p, *end, *key_start, *val_start;
    size_t           key_len, val_len;
    ngx_table_elt_t *h;

    if (hdr_block->len == 0) {
        return;
    }

    p   = hdr_block->data;
    end = p + hdr_block->len;

    while (p < end) {
        /* find colon */
        key_start = p;
        while (p < end && *p != ':' && *p != '\r' && *p != '\n') { p++; }
        if (p >= end || *p != ':') { break; }
        key_len = (size_t)(p - key_start);
        p++; /* skip ':' */

        /* skip optional space */
        while (p < end && *p == ' ') { p++; }
        val_start = p;
        while (p < end && *p != '\r' && *p != '\n') { p++; }
        val_len = (size_t)(p - val_start);

        /* skip \r\n */
        if (p < end && *p == '\r') { p++; }
        if (p < end && *p == '\n') { p++; }

        if (key_len == 0) { continue; }

        h = ngx_list_push(&r->headers_out.headers);
        if (h == NULL) { return; }

        h->hash = 1;

        h->key.data = ngx_palloc(r->pool, key_len + 1);
        if (h->key.data == NULL) { return; }
        ngx_memcpy(h->key.data, key_start, key_len);
        h->key.data[key_len] = '\0';
        h->key.len = key_len;

        h->value.data = ngx_palloc(r->pool, val_len + 1);
        if (h->value.data == NULL) { return; }
        ngx_memcpy(h->value.data, val_start, val_len);
        h->value.data[val_len] = '\0';
        h->value.len = val_len;

        /* handle special headers */
        if (key_len == sizeof("Set-Cookie") - 1
            && ngx_strncasecmp(key_start, (u_char *)"Set-Cookie",
                               key_len) == 0)
        {
            /* already pushed above — nginx will send all entries */
        }
    }
}


/* ── Helper: check if content-type matches any extra_body_types ─────────── */

static ngx_int_t
ngx_http_t1k_content_type_match(ngx_http_request_t *r,
                                  ngx_array_t *types)
{
    ngx_str_t   *ct_types;
    ngx_uint_t   i;
    ngx_str_t    ct;

    if (types == NULL || types->nelts == 0) {
        /* default: text/html */
        ct = r->headers_out.content_type;
        return (ct.len >= sizeof("text/html") - 1
                && ngx_strncasecmp(ct.data, (u_char *)"text/html",
                                   sizeof("text/html") - 1) == 0)
               ? NGX_OK : NGX_DECLINED;
    }

    ct_types = types->elts;
    ct       = r->headers_out.content_type;

    for (i = 0; i < types->nelts; i++) {
        if (ct.len >= ct_types[i].len
            && ngx_strncasecmp(ct.data, ct_types[i].data,
                               ct_types[i].len) == 0)
        {
            return NGX_OK;
        }
    }

    return NGX_DECLINED;
}


/* ── Header filter ───────────────────────────────────────────────────────── */

static ngx_int_t
ngx_http_t1k_header_filter_impl(ngx_http_request_t *r)
{
    ngx_http_t1k_loc_conf_t  *lcf;
    ngx_http_t1k_ctx_t       *ctx;

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_t1k_module);
    ctx = ngx_http_get_module_ctx(r, ngx_http_t1k_module);

    /* ── tx_intercept: response detection ────────────────────────────────── */

    if (lcf->tx_intercept_set && lcf->tx_intercept.len > 0
        && r == r->main)
    {
        if (ctx != NULL && ctx->rsp_done) {
            /* detection already ran */
            if (ctx->rsp_blocked) {
                ngx_int_t  status = ctx->rsp_status
                                  ? ctx->rsp_status
                                  : lcf->tx_error_status;

                if (lcf->tx_error_page.len
                    && ngx_strcmp(lcf->tx_error_page.data, "default") != 0)
                {
                    r->write_event_handler = ngx_http_request_empty_handler;
                    return ngx_http_internal_redirect(r,
                                                      &lcf->tx_error_page,
                                                      NULL);
                }

                r->headers_out.status = (ngx_uint_t)status;
                r->headers_out.content_length_n = -1;
                ngx_http_clear_content_length(r);
                ngx_http_clear_accept_ranges(r);
                return ngx_http_next_header_filter(r);
            }
        } else {
            /*
             * Response detection fires asynchronously via a subrequest to
             * tx_intercept URI.  At header-filter time the upstream response
             * headers are already available.  We launch the subrequest and
             * DELAY sending the header until we have the detection result.
             *
             * For simplicity we collect the body in the body-filter and
             * send both at once after detection.  We suspend the filter
             * chain here by returning NGX_DONE and resume it once the
             * tx subrequest callback fires.
             */
            if (ctx == NULL) {
                ctx = ngx_pcalloc(r->pool, sizeof(ngx_http_t1k_ctx_t));
                if (ctx == NULL) {
                    return NGX_ERROR;
                }
                ngx_http_set_ctx(r, ctx, ngx_http_t1k_module);
            }

            if (!ctx->rsp_done && ctx->subrequest == NULL) {
                ngx_http_request_t        *sr;
                ngx_http_post_subrequest_t *ps;

                ps = ngx_palloc(r->pool, sizeof(ngx_http_post_subrequest_t));
                if (ps == NULL) {
                    return NGX_ERROR;
                }
                ps->handler = ngx_http_t1k_rsp_subrequest_done;
                ps->data    = ctx;

                if (ngx_http_subrequest(r, &lcf->tx_intercept, NULL, &sr,
                                        ps, NGX_HTTP_SUBREQUEST_WAITED)
                    == NGX_ERROR)
                {
                    return NGX_ERROR;
                }

                sr->header_only = 1;
                ctx->subrequest = sr;

                /* suspend this filter chain */
                r->write_event_handler = ngx_http_request_empty_handler;
                return NGX_DONE;
            }
        }
    }

    /* ── t1k_extra_header: inject headers from request detection result ──── */

    if (lcf->t1k_extra_header && ctx != NULL
        && ctx->extra_header.len > 0)
    {
        ngx_http_t1k_inject_headers(r, &ctx->extra_header);
    }

    /* ── inject Set-Cookie if detection service returned one ─────────────── */

    if (ctx != NULL && ctx->cookie.len > 0) {
        ngx_table_elt_t *set_cookie = ngx_list_push(&r->headers_out.headers);
        if (set_cookie) {
            set_cookie->hash  = 1;
            ngx_str_set(&set_cookie->key, "Set-Cookie");
            set_cookie->value = ctx->cookie;
        }
    }

    return ngx_http_next_header_filter(r);
}


/* ── tx subrequest done callback ─────────────────────────────────────────── */

ngx_int_t
ngx_http_t1k_rsp_subrequest_done(ngx_http_request_t *r, void *data,
                                  ngx_int_t rc)
{
    ngx_http_t1k_ctx_t       *ctx = data;
    ngx_http_t1k_loc_conf_t  *lcf;

    ctx->rsp_done      = 1;
    ctx->subrequest    = NULL;

    if (rc == NGX_ERROR || rc >= NGX_HTTP_SPECIAL_RESPONSE) {
        lcf = ngx_http_get_module_loc_conf(r->main, ngx_http_t1k_module);
        if (lcf->tx_next_upstream & T1K_NEXT_UPSTREAM_OFF) {
            ctx->rsp_blocked = 1;
        } else {
            ctx->rsp_blocked = 0; /* pass on error */
        }
    }

    /* re-run the filter chain from the beginning */
    return ngx_http_t1k_header_filter_impl(r->main);
}


/* ── Body filter ─────────────────────────────────────────────────────────── */

static ngx_int_t
ngx_http_t1k_body_filter_impl(ngx_http_request_t *r, ngx_chain_t *in)
{
    ngx_http_t1k_loc_conf_t  *lcf;
    ngx_http_t1k_ctx_t       *ctx;
    ngx_chain_t              *cl, *extra_cl;
    ngx_buf_t                *b;

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_t1k_module);
    ctx = ngx_http_get_module_ctx(r, ngx_http_t1k_module);

    if (!lcf->t1k_extra_body || ctx == NULL || ctx->extra_body.len == 0) {
        return ngx_http_next_body_filter(r, in);
    }

    /* only inject for matching content types */
    if (ngx_http_t1k_content_type_match(r, lcf->t1k_extra_body_types)
        != NGX_OK)
    {
        return ngx_http_next_body_filter(r, in);
    }

    /* find the last buffer in the incoming chain */
    if (in == NULL) {
        return ngx_http_next_body_filter(r, in);
    }

    /* check if the last buffer has the last_buf flag */
    cl = in;
    while (cl->next != NULL) { cl = cl->next; }

    if (!cl->buf->last_buf) {
        return ngx_http_next_body_filter(r, in);
    }

    /* clear last_buf on the current tail and append extra body */
    cl->buf->last_buf = 0;

    b = ngx_calloc_buf(r->pool);
    if (b == NULL) {
        return NGX_ERROR;
    }
    b->pos      = ctx->extra_body.data;
    b->last     = ctx->extra_body.data + ctx->extra_body.len;
    b->memory   = 1;
    b->last_buf = 1;

    extra_cl = ngx_alloc_chain_link(r->pool);
    if (extra_cl == NULL) {
        return NGX_ERROR;
    }
    extra_cl->buf  = b;
    extra_cl->next = NULL;
    cl->next = extra_cl;

    /* update content-length if it was set */
    if (r->headers_out.content_length_n > 0) {
        r->headers_out.content_length_n += (off_t)ctx->extra_body.len;
    }

    return ngx_http_next_body_filter(r, in);
}
