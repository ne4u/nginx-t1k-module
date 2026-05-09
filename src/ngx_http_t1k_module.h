/*
 * ngx_http_t1k_module.h
 *
 * Nginx module implementing the T1K protocol for Chaitin/SafeLine WAF.
 * https://t1k.chaitin.com/en/docs/
 */

#ifndef _NGX_HTTP_T1K_MODULE_H_INCLUDED_
#define _NGX_HTTP_T1K_MODULE_H_INCLUDED_

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>


/* ── T1K wire-protocol constants ─────────────────────────────────────────── */

#define T1K_TAG_HEADER        0x01   /* request  header  */
#define T1K_TAG_BODY          0x02   /* request  body    */
#define T1K_TAG_EXTRA         0x03   /* request  extra   */
#define T1K_TAG_RSP_HEADER    0x11   /* response header  */
#define T1K_TAG_RSP_BODY      0x12   /* response body    */
#define T1K_TAG_RSP_EXTRA     0x13   /* response extra   */
#define T1K_TAG_VERSION       0x20
#define T1K_TAG_ALOG          0x21
#define T1K_TAG_STAT          0x22
#define T1K_TAG_EXTRA_HEADER  0x23
#define T1K_TAG_EXTRA_BODY    0x24
#define T1K_TAG_CONTEXT       0x25
#define T1K_TAG_COOKIE        0x26
#define T1K_TAG_WEB_LOG       0x27
#define T1K_TAG_USER_DATA     0x28

#define T1K_MASK_TAG          0x3fu
#define T1K_MASK_FIRST        0x40u
#define T1K_MASK_LAST         0x80u

#define T1K_SECTION_HDR_SIZE  5     /* 1 tag + 4 size (LE) */

#define T1K_PASS_BYTE         '.'   /* detection service: request is safe    */

#define T1K_NEXT_UPSTREAM_ERROR            0x0001
#define T1K_NEXT_UPSTREAM_TIMEOUT          0x0002
#define T1K_NEXT_UPSTREAM_INVALID_RESPONSE 0x0004
#define T1K_NEXT_UPSTREAM_OFF              0x0008


/* ── Inline protocol helpers ─────────────────────────────────────────────── */

static ngx_inline void
t1k_write_section_hdr(u_char *buf, uint8_t tag, uint32_t sz)
{
    buf[0] = tag;
    buf[1] = (u_char)( sz        & 0xff);
    buf[2] = (u_char)((sz >>  8) & 0xff);
    buf[3] = (u_char)((sz >> 16) & 0xff);
    buf[4] = (u_char)((sz >> 24) & 0xff);
}

static ngx_inline uint32_t
t1k_read_u32le(const u_char *buf)
{
    return (uint32_t)buf[0]
         | ((uint32_t)buf[1] <<  8)
         | ((uint32_t)buf[2] << 16)
         | ((uint32_t)buf[3] << 24);
}


/* ── Response-parse state machine ────────────────────────────────────────── */

typedef enum {
    T1K_PARSE_SECTION_HDR = 0,
    T1K_PARSE_SECTION_BODY,
    T1K_PARSE_DONE
} ngx_http_t1k_parse_state_e;


/* ── Per-request context (stored on parent request pool) ─────────────────── */

typedef struct {
    /* request-detection result */
    unsigned        req_done:1;
    unsigned        req_blocked:1;
    ngx_int_t       req_status;       /* HTTP status to return if blocked */

    /* T1K context blob (forwarded with response detection) */
    ngx_str_t       t1k_context;

    /* response-modification data returned by detection service */
    ngx_str_t       extra_header;
    ngx_str_t       extra_body;
    ngx_str_t       cookie;

    /* response-detection result */
    unsigned        rsp_done:1;
    unsigned        rsp_blocked:1;
    ngx_int_t       rsp_status;

    /* in-flight subrequest */
    ngx_http_request_t  *subrequest;
} ngx_http_t1k_ctx_t;


/* ── Per-upstream-request context (lives on subrequest pool) ─────────────── */

typedef struct {
    /* outbound T1K packet */
    ngx_chain_t    *request_bufs;

    /* inbound parse state */
    ngx_http_t1k_parse_state_e  state;
    u_char          hdr_buf[T1K_SECTION_HDR_SIZE];
    ngx_uint_t      hdr_read;
    uint8_t         cur_tag;
    uint32_t        cur_body_sz;
    uint32_t        cur_body_read;
    ngx_buf_t      *cur_body_buf;

    /* accumulated result fields */
    uint8_t         result_head;      /* '.' = pass  */
    ngx_str_t       result_body;      /* status-code string when blocked */
    ngx_str_t       result_context;
    ngx_str_t       result_extra_hdr;
    ngx_str_t       result_extra_body;
    ngx_str_t       result_cookie;

    /* 0 = request-detection,  1 = response-detection */
    unsigned        is_response:1;

    /* parent ctx to write results into */
    ngx_http_t1k_ctx_t  *parent_ctx;
} ngx_http_t1k_peer_ctx_t;


/* ── Location configuration ──────────────────────────────────────────────── */

typedef struct {
    /* ── request detection (t1k_*) ──────────────────────────────────────── */
    ngx_str_t                    t1k_intercept;      /* detection location URI  */
    ngx_flag_t                   t1k_intercept_set;

    ngx_int_t                    t1k_error_status;   /* default: 403            */
    ngx_str_t                    t1k_error_page;     /* default: "default"      */

    ngx_http_upstream_conf_t     t1k_upstream;       /* used by t1k_pass        */
    ngx_flag_t                   t1k_pass_set;

    size_t                       t1k_body_size;      /* 0 = no limit            */
    size_t                       t1k_buffer_size;

    ngx_uint_t                   t1k_next_upstream;

    /* ── response detection (tx_*) ──────────────────────────────────────── */
    ngx_str_t                    tx_intercept;
    ngx_flag_t                   tx_intercept_set;

    ngx_int_t                    tx_error_status;
    ngx_str_t                    tx_error_page;

    ngx_http_upstream_conf_t     tx_upstream;
    ngx_flag_t                   tx_pass_set;

    size_t                       tx_body_size;
    size_t                       tx_buffer_size;

    ngx_uint_t                   tx_next_upstream;

    /* ── response modification ───────────────────────────────────────────── */
    ngx_flag_t                   t1k_extra_header;
    ngx_flag_t                   t1k_extra_body;
    ngx_array_t                 *t1k_extra_body_types;

    /* ── miscellaneous ───────────────────────────────────────────────────── */
    ngx_int_t                    t1k_ulog;
    ngx_int_t                    t1k_stat;

    ngx_http_complex_value_t    *t1k_src_ip;
    ngx_http_complex_value_t    *t1k_src_port;
    ngx_http_complex_value_t    *t1k_dst_ip;
    ngx_http_complex_value_t    *t1k_dst_port;
} ngx_http_t1k_loc_conf_t;


/* ── External module symbol ──────────────────────────────────────────────── */

extern ngx_module_t  ngx_http_t1k_module;


/* ── Function declarations ───────────────────────────────────────────────── */

/* content handlers */
ngx_int_t  ngx_http_t1k_pass_handler(ngx_http_request_t *r);
ngx_int_t  ngx_http_tx_pass_handler(ngx_http_request_t *r);

/* filter entry points (called from ngx_http_t1k_filter.c) */
ngx_int_t  ngx_http_t1k_header_filter(ngx_http_request_t *r);
ngx_int_t  ngx_http_t1k_body_filter(ngx_http_request_t *r, ngx_chain_t *in);

#endif /* _NGX_HTTP_T1K_MODULE_H_INCLUDED_ */
