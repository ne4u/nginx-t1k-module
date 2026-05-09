/*
 * ngx_http_t1k_pass.c
 *
 * Content handlers for t1k_pass and tx_pass.
 *
 * Each handler:
 *   1. Builds a T1K binary packet from the (parent) HTTP request / response.
 *   2. Connects to the detection service via nginx's upstream infrastructure.
 *   3. Parses the binary T1K response sections.
 *   4. Writes pass/block outcome into the parent request's t1k context.
 *
 * Wire format (request detection):
 *
 *   [TAG_HEADER|MASK_FIRST][u32le size][raw HTTP request headers]
 *   [TAG_BODY             ][u32le size][request body]
 *   [TAG_EXTRA            ][u32le size][extra key:value metadata]
 *   [TAG_VERSION|MASK_LAST][u32le size]["Proto:2\n"]
 *
 * Wire format (response detection adds before TAG_VERSION|MASK_LAST):
 *
 *   [TAG_RSP_HEADER][u32le size][raw HTTP response status + headers]
 *   [TAG_RSP_BODY  ][u32le size][response body (up to tx_body_size)]
 *   [TAG_RSP_EXTRA ][u32le size][response extra metadata]
 *   [TAG_CONTEXT|MASK_LAST][u32le size][context from request detection]
 *
 * Detection service response (one or more sections until MASK_LAST):
 *
 *   [TAG_HEADER|MASK_FIRST][1]['.'] or ['!']   (pass / block)
 *   [TAG_BODY             ][n][status-code string]
 *   [TAG_CONTEXT          ][n][opaque context blob]
 *   [TAG_EXTRA_HEADER     ][n][headers to inject]
 *   [TAG_EXTRA_BODY       ][n][body snippet to inject]
 *   [TAG_COOKIE           ][n][Set-Cookie value]
 *   ...
 *   [last_tag|MASK_LAST   ][n][...]
 */

#include "ngx_http_t1k_module.h"

#include <time.h>


/* ── Forward declarations ────────────────────────────────────────────────── */

static ngx_int_t  ngx_http_t1k_pass_create_request(ngx_http_request_t *r);
static ngx_int_t  ngx_http_t1k_pass_reinit_request(ngx_http_request_t *r);
static ngx_int_t  ngx_http_t1k_pass_process_header(ngx_http_request_t *r);
static void       ngx_http_t1k_pass_abort_request(ngx_http_request_t *r);
static void       ngx_http_t1k_pass_finalize_request(ngx_http_request_t *r,
                                                      ngx_int_t rc);


/* ── UUID generator (simple, not cryptographic) ──────────────────────────── */

static void
ngx_http_t1k_gen_uuid(u_char *out, size_t len)
{
    static ngx_atomic_t  seq;
    struct timespec       ts;
    unsigned long         seed;
    ngx_uint_t            i;
    static const u_char   hex[] = "0123456789abcdef";
    u_char                raw[16];

    clock_gettime(CLOCK_MONOTONIC, &ts);
    seed = (unsigned long)ts.tv_nsec
         ^ ((unsigned long)ts.tv_sec << 20)
         ^ (unsigned long)ngx_atomic_fetch_add(&seq, 1)
         ^ (unsigned long)(uintptr_t)out;

    for (i = 0; i < 16; i++) {
        seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
        raw[i] = (u_char)(seed >> 33);
    }
    /* RFC-4122 v4 markers */
    raw[6] = (raw[6] & 0x0f) | 0x40;
    raw[8] = (raw[8] & 0x3f) | 0x80;

    ngx_snprintf(out, len,
                 "%02xz%02xz%02xz%02xz"
                 "%02xz%02xz"
                 "%02xz%02xz"
                 "%02xz%02xz"
                 "%02xz%02xz%02xz%02xz%02xz%02xz",
                 raw[0],raw[1],raw[2],raw[3],
                 raw[4],raw[5],
                 raw[6],raw[7],
                 raw[8],raw[9],
                 raw[10],raw[11],raw[12],raw[13],raw[14],raw[15]);

    /* replace 'z' separators with proper UUID dashes at offsets 8,13,18,23 */
    for (i = 0; i < len && out[i]; i++) {
        if (out[i] == 'z') { out[i] = (i==8||i==13||i==18||i==23)?'-':'z'; }
    }
}


/* ── Serialize raw HTTP request headers into a flat buffer ───────────────── */

static ngx_buf_t *
ngx_http_t1k_build_req_headers(ngx_http_request_t *r, ngx_pool_t *pool)
{
    ngx_http_request_t   *orig;
    ngx_list_part_t      *part;
    ngx_table_elt_t      *h;
    ngx_uint_t            i;
    size_t                total;
    ngx_buf_t            *b;
    u_char               *p;
    ngx_str_t             method, uri, proto;

    /* use the parent (original) request when called from a subrequest */
    orig = (r->parent != NULL) ? r->parent : r;

    method.data = orig->method_name.data;
    method.len  = orig->method_name.len;
    uri.data    = orig->unparsed_uri.data;
    uri.len     = orig->unparsed_uri.len;
    proto       = ngx_string("HTTP/1.1");

    /* calculate size: "METHOD URI PROTO\r\n" + headers + "\r\n" */
    total = method.len + 1 + uri.len + 1 + proto.len + 2; /* request line */

    /* Host header */
    total += sizeof("Host: ") - 1 + orig->headers_in.host->value.len + 2;

    /* all other headers */
    part = &orig->headers_in.headers.part;
    while (part) {
        h = part->elts;
        for (i = 0; i < part->nelts; i++) {
            if (h[i].hash == 0) { continue; }
            total += h[i].key.len + 2 + h[i].value.len + 2;
        }
        part = part->next;
    }
    total += 2; /* trailing \r\n */

    b = ngx_create_temp_buf(pool, total);
    if (b == NULL) {
        return NULL;
    }

    p = b->pos;
    p = ngx_cpymem(p, method.data,  method.len);
    *p++ = ' ';
    p = ngx_cpymem(p, uri.data,     uri.len);
    *p++ = ' ';
    p = ngx_cpymem(p, proto.data,   proto.len);
    *p++ = '\r'; *p++ = '\n';

    /* Host: */
    p = ngx_cpymem(p, "Host: ", 6);
    p = ngx_cpymem(p, orig->headers_in.host->value.data,
                   orig->headers_in.host->value.len);
    *p++ = '\r'; *p++ = '\n';

    part = &orig->headers_in.headers.part;
    while (part) {
        h = part->elts;
        for (i = 0; i < part->nelts; i++) {
            if (h[i].hash == 0) { continue; }
            /* skip Host — already written */
            if (h[i].key.len == sizeof("Host") - 1
                && ngx_strncasecmp(h[i].key.data,
                                   (u_char *)"Host",
                                   sizeof("Host") - 1) == 0)
            {
                continue;
            }
            p = ngx_cpymem(p, h[i].key.data,   h[i].key.len);
            *p++ = ':'; *p++ = ' ';
            p = ngx_cpymem(p, h[i].value.data, h[i].value.len);
            *p++ = '\r'; *p++ = '\n';
        }
        part = part->next;
    }
    *p++ = '\r'; *p++ = '\n';

    b->last = p;
    return b;
}


/* ── Build the Extra metadata section ────────────────────────────────────── */

static ngx_buf_t *
ngx_http_t1k_build_extra(ngx_http_request_t *r, ngx_pool_t *pool,
                          int is_response, ngx_http_t1k_loc_conf_t *lcf)
{
    ngx_http_request_t  *orig;
    u_char               uuid[37];
    ngx_str_t            src_ip, src_port, dst_ip, dst_port;
    ngx_str_t            scheme;
    ngx_buf_t           *b;
    size_t               sz;
    u_char              *p;
    long long            ts_ms;
    struct timespec      ts;

    orig = (r->parent != NULL) ? r->parent : r;

    /* source IP */
    if (lcf->t1k_src_ip) {
        ngx_http_complex_value(orig, lcf->t1k_src_ip, &src_ip);
    } else {
        src_ip = orig->connection->addr_text;
    }

    /* source port */
    if (lcf->t1k_src_port) {
        ngx_http_complex_value(orig, lcf->t1k_src_port, &src_port);
    } else {
        struct sockaddr_in  *sin;
        u_char               port_buf[8];
        sin = (struct sockaddr_in *)orig->connection->sockaddr;
        src_port.data = ngx_palloc(pool, 8);
        if (src_port.data == NULL) { return NULL; }
        src_port.len  = ngx_sprintf(port_buf, "%d",
                                    ntohs(sin->sin_port)) - port_buf;
        ngx_memcpy(src_port.data, port_buf, src_port.len);
    }

    /* destination IP */
    if (lcf->t1k_dst_ip) {
        ngx_http_complex_value(orig, lcf->t1k_dst_ip, &dst_ip);
    } else {
        ngx_str_t tmp = ngx_string("127.0.0.1");
        dst_ip = tmp;
        /* try to get the actual local address */
        if (orig->headers_in.host) {
            dst_ip = orig->headers_in.host->value;
        }
    }

    /* destination port */
    if (lcf->t1k_dst_port) {
        ngx_http_complex_value(orig, lcf->t1k_dst_port, &dst_port);
    } else {
        ngx_str_t tmp = ngx_string("80");
        dst_port = tmp;
    }

    /* scheme */
#if (NGX_HTTP_SSL)
    if (orig->connection->ssl) {
        ngx_str_set(&scheme, "https");
    } else {
        ngx_str_set(&scheme, "http");
    }
#else
    ngx_str_set(&scheme, "http");
#endif

    /* UUID */
    ngx_memzero(uuid, sizeof(uuid));
    ngx_http_t1k_gen_uuid(uuid, sizeof(uuid) - 1);

    /* timestamp in milliseconds */
    clock_gettime(CLOCK_REALTIME, &ts);
    ts_ms = (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;

    /* calculate buffer size (generous estimate) */
    sz = scheme.len + src_ip.len + src_port.len
       + dst_ip.len + dst_port.len + 37 /* uuid */
       + 128 /* fixed keys + values */;

    b = ngx_create_temp_buf(pool, sz);
    if (b == NULL) {
        return NULL;
    }

    p = b->pos;

    if (!is_response) {
        p = ngx_slprintf(p, b->end,
                "Scheme:%V\n"
                "ProxyName:nginx-t1k\n"
                "RemoteAddr:%V\n"
                "RemotePort:%V\n"
                "LocalAddr:%V\n"
                "LocalPort:%V\n"
                "UUID:%s\n"
                "HasRspIfOK:n\n"
                "HasRspIfBlock:n\n"
                "ReqBeginTime:%L\n",
                &scheme,
                &src_ip, &src_port,
                &dst_ip, &dst_port,
                uuid,
                ts_ms);
    } else {
        p = ngx_slprintf(p, b->end,
                "Scheme:%V\n"
                "ProxyName:nginx-t1k\n"
                "RemoteAddr:%V\n"
                "RemotePort:%V\n"
                "LocalAddr:%V\n"
                "LocalPort:%V\n"
                "UUID:%s\n"
                "RspBeginTime:%L\n",
                &scheme,
                &src_ip, &src_port,
                &dst_ip, &dst_port,
                uuid,
                ts_ms);
    }

    b->last = p;
    return b;
}


/* ── Build the full T1K request packet (chain of bufs) ───────────────────── */

static ngx_int_t
ngx_http_t1k_build_packet(ngx_http_request_t *r,
                           ngx_http_t1k_peer_ctx_t *pctx,
                           ngx_http_t1k_loc_conf_t *lcf,
                           int is_response)
{
    ngx_buf_t    *b_hdr_sec, *b_req_hdr;
    ngx_buf_t    *b_body_sec, *b_extra_sec;
    ngx_buf_t    *b_extra, *b_ver_sec;
    ngx_chain_t  *cl, *cl_tail;
    u_char       *hdr;
    ngx_pool_t   *pool = r->pool;
    ngx_http_t1k_ctx_t *parent_ctx;
    ngx_http_request_t *orig;

    orig       = (r->parent != NULL) ? r->parent : r;
    parent_ctx = pctx->parent_ctx;

    /* ── 1. Request headers section ──────────────────────────────────────── */

    b_req_hdr = ngx_http_t1k_build_req_headers(r, pool);
    if (b_req_hdr == NULL) {
        return NGX_ERROR;
    }

    hdr = ngx_palloc(pool, T1K_SECTION_HDR_SIZE);
    if (hdr == NULL) { return NGX_ERROR; }
    t1k_write_section_hdr(hdr,
                          (uint8_t)(T1K_TAG_HEADER | T1K_MASK_FIRST),
                          (uint32_t)(b_req_hdr->last - b_req_hdr->pos));

    b_hdr_sec = ngx_calloc_buf(pool);
    if (b_hdr_sec == NULL) { return NGX_ERROR; }
    b_hdr_sec->pos      = hdr;
    b_hdr_sec->last     = hdr + T1K_SECTION_HDR_SIZE;
    b_hdr_sec->memory   = 1;

    cl = ngx_alloc_chain_link(pool);
    if (cl == NULL) { return NGX_ERROR; }
    cl->buf  = b_hdr_sec;
    cl->next = NULL;
    cl_tail  = cl;
    pctx->request_bufs = cl;

    cl = ngx_alloc_chain_link(pool);
    if (cl == NULL) { return NGX_ERROR; }
    cl->buf  = b_req_hdr;
    cl->next = NULL;
    cl_tail->next = cl;
    cl_tail = cl;

    /* ── 2. Request body section ─────────────────────────────────────────── */
    {
        off_t     body_len = 0;
        ngx_buf_t *body_buf = NULL;
        u_char    *body_hdr;

        if (orig->request_body && orig->request_body->bufs) {
            ngx_chain_t *bc = orig->request_body->bufs;
            while (bc) {
                body_len += ngx_buf_size(bc->buf);
                bc = bc->next;
            }
        }

        if (lcf->t1k_body_size > 0 && (size_t)body_len > lcf->t1k_body_size) {
            body_len = (off_t)lcf->t1k_body_size;
        }

        body_hdr = ngx_palloc(pool, T1K_SECTION_HDR_SIZE);
        if (body_hdr == NULL) { return NGX_ERROR; }
        t1k_write_section_hdr(body_hdr, T1K_TAG_BODY, (uint32_t)body_len);

        b_body_sec = ngx_calloc_buf(pool);
        if (b_body_sec == NULL) { return NGX_ERROR; }
        b_body_sec->pos    = body_hdr;
        b_body_sec->last   = body_hdr + T1K_SECTION_HDR_SIZE;
        b_body_sec->memory = 1;

        cl = ngx_alloc_chain_link(pool);
        if (cl == NULL) { return NGX_ERROR; }
        cl->buf  = b_body_sec;
        cl->next = NULL;
        cl_tail->next = cl;
        cl_tail = cl;

        if (body_len > 0 && orig->request_body && orig->request_body->bufs) {
            off_t       remaining = body_len;
            ngx_chain_t *bc       = orig->request_body->bufs;

            while (bc && remaining > 0) {
                off_t chunk = ngx_buf_size(bc->buf);
                if (chunk > remaining) { chunk = remaining; }

                ngx_buf_t *slice = ngx_calloc_buf(pool);
                if (slice == NULL) { return NGX_ERROR; }
                *slice      = *bc->buf;
                slice->last = slice->pos + (size_t)chunk;
                slice->memory = 1;

                cl = ngx_alloc_chain_link(pool);
                if (cl == NULL) { return NGX_ERROR; }
                cl->buf  = slice;
                cl->next = NULL;
                cl_tail->next = cl;
                cl_tail = cl;

                remaining -= chunk;
                bc = bc->next;
            }
        }
    }

    /* ── 3. Response headers + body (for response detection) ─────────────── */

    if (is_response) {
        ngx_http_upstream_t  *u = orig->upstream;
        ngx_list_part_t      *part;
        ngx_table_elt_t      *h;
        ngx_uint_t            i;
        size_t                rsp_hdr_sz = 0;
        ngx_buf_t            *b_rsp_hdr_data;
        u_char               *p;

        if (u == NULL) {
            return NGX_ERROR;
        }

        /* serialize status line + response headers */
        rsp_hdr_sz += sizeof("HTTP/1.1 XXX \r\n") + 8;
        part = &u->headers_in.headers.part;
        while (part) {
            h = part->elts;
            for (i = 0; i < part->nelts; i++) {
                if (h[i].hash == 0) { continue; }
                rsp_hdr_sz += h[i].key.len + 2 + h[i].value.len + 2;
            }
            part = part->next;
        }
        rsp_hdr_sz += 2; /* trailing \r\n */

        b_rsp_hdr_data = ngx_create_temp_buf(pool, rsp_hdr_sz + 32);
        if (b_rsp_hdr_data == NULL) { return NGX_ERROR; }

        p = b_rsp_hdr_data->pos;
        p = ngx_slprintf(p, b_rsp_hdr_data->end,
                         "HTTP/1.1 %ui %s\r\n",
                         u->headers_in.status_n,
                         (u->headers_in.status_line.len
                              ? (char *)u->headers_in.status_line.data : ""));

        part = &u->headers_in.headers.part;
        while (part) {
            h = part->elts;
            for (i = 0; i < part->nelts; i++) {
                if (h[i].hash == 0) { continue; }
                p = ngx_cpymem(p, h[i].key.data,   h[i].key.len);
                *p++ = ':'; *p++ = ' ';
                p = ngx_cpymem(p, h[i].value.data, h[i].value.len);
                *p++ = '\r'; *p++ = '\n';
            }
            part = part->next;
        }
        *p++ = '\r'; *p++ = '\n';
        b_rsp_hdr_data->last = p;

        /* emit TAG_RSP_HEADER section */
        {
            u_char *sh = ngx_palloc(pool, T1K_SECTION_HDR_SIZE);
            if (sh == NULL) { return NGX_ERROR; }
            t1k_write_section_hdr(sh, T1K_TAG_RSP_HEADER,
                                  (uint32_t)(b_rsp_hdr_data->last
                                             - b_rsp_hdr_data->pos));
            ngx_buf_t *sh_buf = ngx_calloc_buf(pool);
            if (sh_buf == NULL) { return NGX_ERROR; }
            sh_buf->pos = sh; sh_buf->last = sh + T1K_SECTION_HDR_SIZE;
            sh_buf->memory = 1;

            cl = ngx_alloc_chain_link(pool);
            if (cl == NULL) { return NGX_ERROR; }
            cl->buf = sh_buf; cl->next = NULL;
            cl_tail->next = cl; cl_tail = cl;

            cl = ngx_alloc_chain_link(pool);
            if (cl == NULL) { return NGX_ERROR; }
            cl->buf = b_rsp_hdr_data; cl->next = NULL;
            cl_tail->next = cl; cl_tail = cl;
        }

        /* emit TAG_RSP_BODY section (body stored in u->buffer / bufs) */
        {
            off_t     rsp_body = 0;
            ngx_buf_t *rsp_body_buf = u->buffer.pos
                                      ? &u->buffer : NULL;

            if (rsp_body_buf && rsp_body_buf->pos < rsp_body_buf->last) {
                rsp_body = rsp_body_buf->last - rsp_body_buf->pos;
            }
            if (lcf->tx_body_size > 0
                && (size_t)rsp_body > lcf->tx_body_size)
            {
                rsp_body = (off_t)lcf->tx_body_size;
            }

            u_char *sb = ngx_palloc(pool, T1K_SECTION_HDR_SIZE);
            if (sb == NULL) { return NGX_ERROR; }
            t1k_write_section_hdr(sb, T1K_TAG_RSP_BODY, (uint32_t)rsp_body);

            ngx_buf_t *sb_buf = ngx_calloc_buf(pool);
            if (sb_buf == NULL) { return NGX_ERROR; }
            sb_buf->pos = sb; sb_buf->last = sb + T1K_SECTION_HDR_SIZE;
            sb_buf->memory = 1;

            cl = ngx_alloc_chain_link(pool);
            if (cl == NULL) { return NGX_ERROR; }
            cl->buf = sb_buf; cl->next = NULL;
            cl_tail->next = cl; cl_tail = cl;

            if (rsp_body > 0 && rsp_body_buf) {
                ngx_buf_t *data_buf = ngx_calloc_buf(pool);
                if (data_buf == NULL) { return NGX_ERROR; }
                *data_buf = *rsp_body_buf;
                data_buf->last = data_buf->pos + (size_t)rsp_body;
                data_buf->memory = 1;

                cl = ngx_alloc_chain_link(pool);
                if (cl == NULL) { return NGX_ERROR; }
                cl->buf = data_buf; cl->next = NULL;
                cl_tail->next = cl; cl_tail = cl;
            }
        }

        /* emit TAG_RSP_EXTRA section */
        {
            ngx_buf_t *b_rsp_extra = ngx_http_t1k_build_extra(r, pool,
                                                               1, lcf);
            if (b_rsp_extra == NULL) { return NGX_ERROR; }

            u_char *se = ngx_palloc(pool, T1K_SECTION_HDR_SIZE);
            if (se == NULL) { return NGX_ERROR; }
            t1k_write_section_hdr(se, T1K_TAG_RSP_EXTRA,
                                  (uint32_t)(b_rsp_extra->last
                                             - b_rsp_extra->pos));
            ngx_buf_t *se_buf = ngx_calloc_buf(pool);
            if (se_buf == NULL) { return NGX_ERROR; }
            se_buf->pos = se; se_buf->last = se + T1K_SECTION_HDR_SIZE;
            se_buf->memory = 1;

            cl = ngx_alloc_chain_link(pool);
            if (cl == NULL) { return NGX_ERROR; }
            cl->buf = se_buf; cl->next = NULL;
            cl_tail->next = cl; cl_tail = cl;

            cl = ngx_alloc_chain_link(pool);
            if (cl == NULL) { return NGX_ERROR; }
            cl->buf = b_rsp_extra; cl->next = NULL;
            cl_tail->next = cl; cl_tail = cl;
        }
    }

    /* ── 4. Extra (request metadata) section ─────────────────────────────── */

    {
        uint8_t extra_tag = is_response ? T1K_TAG_RSP_EXTRA : T1K_TAG_EXTRA;

        if (!is_response) {
            b_extra = ngx_http_t1k_build_extra(r, pool, 0, lcf);
            if (b_extra == NULL) { return NGX_ERROR; }

            u_char *xe = ngx_palloc(pool, T1K_SECTION_HDR_SIZE);
            if (xe == NULL) { return NGX_ERROR; }
            t1k_write_section_hdr(xe, extra_tag,
                                  (uint32_t)(b_extra->last - b_extra->pos));

            b_extra_sec = ngx_calloc_buf(pool);
            if (b_extra_sec == NULL) { return NGX_ERROR; }
            b_extra_sec->pos = xe; b_extra_sec->last = xe + T1K_SECTION_HDR_SIZE;
            b_extra_sec->memory = 1;

            cl = ngx_alloc_chain_link(pool);
            if (cl == NULL) { return NGX_ERROR; }
            cl->buf = b_extra_sec; cl->next = NULL;
            cl_tail->next = cl; cl_tail = cl;

            cl = ngx_alloc_chain_link(pool);
            if (cl == NULL) { return NGX_ERROR; }
            cl->buf = b_extra; cl->next = NULL;
            cl_tail->next = cl; cl_tail = cl;
        }
    }

    /* ── 5. Version section ───────────────────────────────────────────────── */

    {
        static u_char proto_str[] = "Proto:2\n";
        size_t        proto_len   = sizeof(proto_str) - 1;

        /* For response detection the TAG_VERSION is NOT the last section;
         * TAG_CONTEXT|MASK_LAST comes after.  For request detection it is. */
        uint8_t  ver_tag = is_response
                         ? T1K_TAG_VERSION
                         : (uint8_t)(T1K_TAG_VERSION | T1K_MASK_LAST);

        u_char *vh = ngx_palloc(pool, T1K_SECTION_HDR_SIZE);
        if (vh == NULL) { return NGX_ERROR; }
        t1k_write_section_hdr(vh, ver_tag, (uint32_t)proto_len);

        ngx_buf_t *vd = ngx_calloc_buf(pool);
        if (vd == NULL) { return NGX_ERROR; }
        vd->pos = proto_str; vd->last = proto_str + proto_len;
        vd->memory = 1;

        b_ver_sec = ngx_calloc_buf(pool);
        if (b_ver_sec == NULL) { return NGX_ERROR; }
        b_ver_sec->pos = vh; b_ver_sec->last = vh + T1K_SECTION_HDR_SIZE;
        b_ver_sec->memory = 1;

        cl = ngx_alloc_chain_link(pool);
        if (cl == NULL) { return NGX_ERROR; }
        cl->buf = b_ver_sec; cl->next = NULL;
        cl_tail->next = cl; cl_tail = cl;

        cl = ngx_alloc_chain_link(pool);
        if (cl == NULL) { return NGX_ERROR; }
        cl->buf = vd; cl->next = NULL;
        cl_tail->next = cl; cl_tail = cl;
    }

    /* ── 6. Context section (response detection only, MASK_LAST) ─────────── */

    if (is_response && parent_ctx) {
        ngx_str_t ctx_data = parent_ctx->t1k_context;

        u_char *ch = ngx_palloc(pool, T1K_SECTION_HDR_SIZE);
        if (ch == NULL) { return NGX_ERROR; }
        t1k_write_section_hdr(ch,
                              (uint8_t)(T1K_TAG_CONTEXT | T1K_MASK_LAST),
                              (uint32_t)ctx_data.len);

        ngx_buf_t *ch_buf = ngx_calloc_buf(pool);
        if (ch_buf == NULL) { return NGX_ERROR; }
        ch_buf->pos = ch; ch_buf->last = ch + T1K_SECTION_HDR_SIZE;
        ch_buf->memory = 1;

        cl = ngx_alloc_chain_link(pool);
        if (cl == NULL) { return NGX_ERROR; }
        cl->buf = ch_buf; cl->next = NULL;
        cl_tail->next = cl; cl_tail = cl;

        if (ctx_data.len > 0) {
            ngx_buf_t *cd = ngx_calloc_buf(pool);
            if (cd == NULL) { return NGX_ERROR; }
            cd->pos = ctx_data.data;
            cd->last = ctx_data.data + ctx_data.len;
            cd->memory = 1;

            cl = ngx_alloc_chain_link(pool);
            if (cl == NULL) { return NGX_ERROR; }
            cl->buf = cd; cl->next = NULL;
            cl_tail->next = cl; /* cl_tail = cl; */
        }
    }

    return NGX_OK;
}


/* ── upstream callback: create_request ──────────────────────────────────── */

static ngx_int_t
ngx_http_t1k_pass_create_request(ngx_http_request_t *r)
{
    ngx_http_t1k_peer_ctx_t  *pctx;
    ngx_http_t1k_loc_conf_t  *lcf;

    pctx = ngx_http_get_module_ctx(r, ngx_http_t1k_module);
    lcf  = ngx_http_get_module_loc_conf(r, ngx_http_t1k_module);

    if (ngx_http_t1k_build_packet(r, pctx, lcf, pctx->is_response)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    r->upstream->request_bufs = pctx->request_bufs;
    return NGX_OK;
}


/* ── upstream callback: reinit_request ──────────────────────────────────── */

static ngx_int_t
ngx_http_t1k_pass_reinit_request(ngx_http_request_t *r)
{
    ngx_http_t1k_peer_ctx_t  *pctx;

    pctx = ngx_http_get_module_ctx(r, ngx_http_t1k_module);
    if (pctx == NULL) { return NGX_OK; }

    /* reset parse state for retry */
    pctx->state       = T1K_PARSE_SECTION_HDR;
    pctx->hdr_read    = 0;
    pctx->cur_tag     = 0;
    pctx->cur_body_sz = 0;
    pctx->cur_body_read = 0;
    pctx->result_head = 0;

    return NGX_OK;
}


/* ── upstream callback: process_header (parse full T1K response) ─────────── */

static ngx_int_t
ngx_http_t1k_pass_process_header(ngx_http_request_t *r)
{
    ngx_http_upstream_t      *u;
    ngx_http_t1k_peer_ctx_t  *pctx;
    ngx_http_t1k_ctx_t       *parent_ctx;
    u_char                   *pos, *last;
    int                       saw_last;

    u   = r->upstream;
    pos = u->buffer.pos;
    last = u->buffer.last;

    pctx = ngx_http_get_module_ctx(r, ngx_http_t1k_module);
    if (pctx == NULL) {
        return NGX_HTTP_UPSTREAM_INVALID_HEADER;
    }

    parent_ctx = pctx->parent_ctx;
    saw_last   = 0;

    while (pos < last) {

        if (pctx->state == T1K_PARSE_DONE) {
            break;
        }

        if (pctx->state == T1K_PARSE_SECTION_HDR) {
            /* accumulate 5-byte header */
            size_t need = T1K_SECTION_HDR_SIZE - pctx->hdr_read;
            size_t avail = (size_t)(last - pos);
            size_t take  = avail < need ? avail : need;

            ngx_memcpy(pctx->hdr_buf + pctx->hdr_read, pos, take);
            pctx->hdr_read += take;
            pos            += take;

            if (pctx->hdr_read < T1K_SECTION_HDR_SIZE) {
                break; /* need more data */
            }

            pctx->cur_tag      = pctx->hdr_buf[0];
            pctx->cur_body_sz  = t1k_read_u32le(pctx->hdr_buf + 1);
            pctx->cur_body_read = 0;
            pctx->hdr_read     = 0;

            if (pctx->cur_body_sz > 0) {
                pctx->cur_body_buf = ngx_create_temp_buf(r->pool,
                                                         pctx->cur_body_sz);
                if (pctx->cur_body_buf == NULL) {
                    return NGX_HTTP_UPSTREAM_INVALID_HEADER;
                }
            } else {
                pctx->cur_body_buf = NULL;
            }

            pctx->state = T1K_PARSE_SECTION_BODY;
        }

        if (pctx->state == T1K_PARSE_SECTION_BODY) {
            uint32_t need  = pctx->cur_body_sz - pctx->cur_body_read;
            size_t   avail = (size_t)(last - pos);
            size_t   take  = (size_t)need < avail ? (size_t)need : avail;

            if (take > 0 && pctx->cur_body_buf) {
                ngx_memcpy(pctx->cur_body_buf->pos + pctx->cur_body_read,
                           pos, take);
                pctx->cur_body_read += (uint32_t)take;
                pos += take;
            }

            if (pctx->cur_body_read < pctx->cur_body_sz) {
                break; /* need more data */
            }

            /* section complete — process it */
            uint8_t base_tag = pctx->cur_tag & (uint8_t)T1K_MASK_TAG;
            u_char *body     = pctx->cur_body_buf
                             ? pctx->cur_body_buf->pos : NULL;
            uint32_t body_sz = pctx->cur_body_sz;

            switch (base_tag) {

            case T1K_TAG_HEADER:
                if (body_sz >= 1) {
                    pctx->result_head = body[0];
                }
                break;

            case T1K_TAG_BODY:
                if (body && body_sz > 0) {
                    pctx->result_body.data = ngx_palloc(r->pool, body_sz + 1);
                    if (pctx->result_body.data) {
                        ngx_memcpy(pctx->result_body.data, body, body_sz);
                        pctx->result_body.data[body_sz] = '\0';
                        pctx->result_body.len = body_sz;
                    }
                }
                break;

            case T1K_TAG_CONTEXT:
                if (body && body_sz > 0) {
                    pctx->result_context.data = ngx_palloc(r->pool, body_sz);
                    if (pctx->result_context.data) {
                        ngx_memcpy(pctx->result_context.data, body, body_sz);
                        pctx->result_context.len = body_sz;
                    }
                }
                break;

            case T1K_TAG_EXTRA_HEADER:
                if (body && body_sz > 0) {
                    pctx->result_extra_hdr.data = ngx_palloc(r->pool, body_sz);
                    if (pctx->result_extra_hdr.data) {
                        ngx_memcpy(pctx->result_extra_hdr.data, body, body_sz);
                        pctx->result_extra_hdr.len = body_sz;
                    }
                }
                break;

            case T1K_TAG_EXTRA_BODY:
                if (body && body_sz > 0) {
                    pctx->result_extra_body.data = ngx_palloc(r->pool, body_sz);
                    if (pctx->result_extra_body.data) {
                        ngx_memcpy(pctx->result_extra_body.data, body, body_sz);
                        pctx->result_extra_body.len = body_sz;
                    }
                }
                break;

            case T1K_TAG_COOKIE:
                if (body && body_sz > 0) {
                    pctx->result_cookie.data = ngx_palloc(r->pool, body_sz);
                    if (pctx->result_cookie.data) {
                        ngx_memcpy(pctx->result_cookie.data, body, body_sz);
                        pctx->result_cookie.len = body_sz;
                    }
                }
                break;

            default:
                break;
            }

            /* check MASK_LAST */
            if (pctx->cur_tag & T1K_MASK_LAST) {
                saw_last = 1;
                pctx->state = T1K_PARSE_DONE;
                break;
            }

            /* reset for next section */
            pctx->state       = T1K_PARSE_SECTION_HDR;
            pctx->hdr_read    = 0;
            pctx->cur_body_buf = NULL;
        }
    }

    u->buffer.pos = pos;

    if (!saw_last && pctx->state != T1K_PARSE_DONE) {
        return NGX_AGAIN; /* wait for more data */
    }

    /* ── Detection result is complete — write into parent ctx ─────────────── */

    if (parent_ctx) {
        int blocked = (pctx->result_head != T1K_PASS_BYTE);

        if (!pctx->is_response) {
            parent_ctx->req_done    = 1;
            parent_ctx->req_blocked = blocked;

            if (blocked && pctx->result_body.len > 0) {
                ngx_int_t code = ngx_atoi(pctx->result_body.data,
                                          pctx->result_body.len);
                parent_ctx->req_status = (code > 0) ? code : NGX_HTTP_FORBIDDEN;
            }

            if (pctx->result_context.len > 0) {
                parent_ctx->t1k_context = pctx->result_context;
            }
            if (pctx->result_extra_hdr.len > 0) {
                parent_ctx->extra_header = pctx->result_extra_hdr;
            }
            if (pctx->result_extra_body.len > 0) {
                parent_ctx->extra_body = pctx->result_extra_body;
            }
            if (pctx->result_cookie.len > 0) {
                parent_ctx->cookie = pctx->result_cookie;
            }
        } else {
            parent_ctx->rsp_done    = 1;
            parent_ctx->rsp_blocked = blocked;

            if (blocked && pctx->result_body.len > 0) {
                ngx_int_t code = ngx_atoi(pctx->result_body.data,
                                          pctx->result_body.len);
                parent_ctx->rsp_status = (code > 0) ? code : NGX_HTTP_FORBIDDEN;
            }

            if (pctx->result_extra_hdr.len > 0) {
                parent_ctx->extra_header = pctx->result_extra_hdr;
            }
            if (pctx->result_extra_body.len > 0) {
                parent_ctx->extra_body = pctx->result_extra_body;
            }
            if (pctx->result_cookie.len > 0) {
                parent_ctx->cookie = pctx->result_cookie;
            }
        }
    }

    /* Synthesize an HTTP status line for nginx's upstream machinery */
    u->headers_in.status_n    = NGX_HTTP_OK;
    u->state->status          = NGX_HTTP_OK;
    u->headers_in.status_line.data = (u_char *)"200 OK";
    u->headers_in.status_line.len  = 6;

    return NGX_OK;
}


/* ── upstream callback: abort / finalize ─────────────────────────────────── */

static void
ngx_http_t1k_pass_abort_request(ngx_http_request_t *r)
{
    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "t1k_pass: abort request");
}

static void
ngx_http_t1k_pass_finalize_request(ngx_http_request_t *r, ngx_int_t rc)
{
    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "t1k_pass: finalize request rc=%i", rc);
}


/* ── Shared upstream initialisation logic ────────────────────────────────── */

static ngx_int_t
ngx_http_t1k_upstream_init(ngx_http_request_t *r,
                            ngx_http_upstream_conf_t *ucf,
                            int is_response)
{
    ngx_http_upstream_t      *u;
    ngx_http_t1k_peer_ctx_t  *pctx;
    ngx_http_t1k_ctx_t       *parent_ctx;
    ngx_http_request_t       *orig;

    if (ngx_http_upstream_create(r) != NGX_OK) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    /* find / create parent context */
    orig = (r->parent != NULL) ? r->parent : r;
    parent_ctx = ngx_http_get_module_ctx(orig, ngx_http_t1k_module);
    if (parent_ctx == NULL) {
        parent_ctx = ngx_pcalloc(orig->pool, sizeof(ngx_http_t1k_ctx_t));
        if (parent_ctx == NULL) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }
        ngx_http_set_ctx(orig, parent_ctx, ngx_http_t1k_module);
    }

    /* per-upstream context on subrequest pool */
    pctx = ngx_pcalloc(r->pool, sizeof(ngx_http_t1k_peer_ctx_t));
    if (pctx == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    pctx->is_response = is_response;
    pctx->parent_ctx  = parent_ctx;
    pctx->state       = T1K_PARSE_SECTION_HDR;
    ngx_http_set_ctx(r, pctx, ngx_http_t1k_module);

    u = r->upstream;

    u->conf = ucf;

    u->buffering = 0;

    u->create_request   = ngx_http_t1k_pass_create_request;
    u->reinit_request   = ngx_http_t1k_pass_reinit_request;
    u->process_header   = ngx_http_t1k_pass_process_header;
    u->abort_request    = ngx_http_t1k_pass_abort_request;
    u->finalize_request = ngx_http_t1k_pass_finalize_request;

    /* binary protocol — skip nginx's HTTP header parsing */
    u->input_filter_init = NULL;
    u->input_filter      = NULL;

    r->main->count++;

    ngx_http_upstream_init(r);
    return NGX_DONE;
}


/* ── Content handler: t1k_pass ───────────────────────────────────────────── */

ngx_int_t
ngx_http_t1k_pass_handler(ngx_http_request_t *r)
{
    ngx_http_t1k_loc_conf_t  *lcf;

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_t1k_module);

    if (!lcf->t1k_pass_set
        || lcf->t1k_upstream.upstream == NULL)
    {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    return ngx_http_t1k_upstream_init(r, &lcf->t1k_upstream, 0);
}


/* ── Content handler: tx_pass ────────────────────────────────────────────── */

ngx_int_t
ngx_http_tx_pass_handler(ngx_http_request_t *r)
{
    ngx_http_t1k_loc_conf_t  *lcf;

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_t1k_module);

    if (!lcf->tx_pass_set
        || lcf->tx_upstream.upstream == NULL)
    {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    return ngx_http_t1k_upstream_init(r, &lcf->tx_upstream, 1);
}
