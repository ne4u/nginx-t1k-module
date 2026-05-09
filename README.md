# ngx_http_t1k_module

An Nginx dynamic module implementing the **T1K protocol** for the
[Chaitin / SafeLine](https://github.com/chaitin/safeline) Web Application
Firewall.

Protocol documentation: <https://t1k.chaitin.com/en/docs/>  
Go reference implementation: <https://github.com/chaitin/t1k-go>

---

## How it works

```
Client → Nginx → [t1k_intercept phase handler]
                     │
                     └─ subrequest to detection location
                             │
                             └─ [t1k_pass content handler]
                                     │  T1K binary protocol (TCP)
                                     └─────────────────────────► SafeLine WAF
                                     ◄─────────────────────────────────────┘
                                         pass (.) / block (status code)
                     │
                     ├─ PASS  → continue to upstream
                     └─ BLOCK → return t1k_error_page
```

For **response detection** (`tx_intercept`) the header/body filter chain
buffers the upstream response and sends it to the detection service before
forwarding it to the client.

---

## Wire format

### Request detection (client → T1K service)

| Byte 0 (tag)               | Bytes 1-4 (LE size) | Body                          |
|----------------------------|---------------------|-------------------------------|
| `0x41` `(HEADER\|FIRST)`   | N                   | Raw HTTP request headers      |
| `0x02` `(BODY)`            | N                   | Request body                  |
| `0x03` `(EXTRA)`           | N                   | `Key:Value\n` metadata        |
| `0xA0` `(VERSION\|LAST)`   | 8                   | `Proto:2\n`                   |

### Response detection adds (between EXTRA and VERSION):

| Tag                         | Body                            |
|-----------------------------|---------------------------------|
| `0x11` `(RSP_HEADER)`       | Raw HTTP response status+headers|
| `0x12` `(RSP_BODY)`         | Response body (≤ tx_body_size)  |
| `0x13` `(RSP_EXTRA)`        | `Key:Value\n` response metadata |
| `0x20` `(VERSION)`          | `Proto:2\n`                     |
| `0xA5` `(CONTEXT\|LAST)`    | Opaque context from req result  |

### Detection service response (one or more sections until `MASK_LAST`):

| Tag              | Body                                    |
|------------------|-----------------------------------------|
| `HEADER\|FIRST`  | 1 byte: `'.'` = pass, other = block     |
| `BODY`           | HTTP status code string (if blocked)    |
| `CONTEXT`        | Opaque blob for response detection      |
| `EXTRA_HEADER`   | Response headers to inject              |
| `EXTRA_BODY`     | Body snippet to inject                  |
| `COOKIE`         | `Set-Cookie` value                      |

---

## Building

```bash
# Static module
cd /path/to/nginx-src
./configure --add-module=/path/to/nginx-t1k-module
make && make install

# Dynamic module
./configure --add-dynamic-module=/path/to/nginx-t1k-module
make modules
# then: load_module modules/ngx_http_t1k_module.so;
#       load_module modules/ngx_http_t1k_filter_module.so;
```

---

## Configuration example

```nginx
http {
    server {
        listen 80;
        server_name example.com;

        # ── Request detection ─────────────────────────────────────────
        t1k_intercept      @t1k_detect;
        t1k_error_page     403 @t1k_block;
        t1k_connect_timeout 5s;
        t1k_send_timeout    5s;
        t1k_read_timeout    5s;

        # ── Response detection ────────────────────────────────────────
        tx_intercept       @tx_detect;
        tx_error_page      403 @t1k_block;

        # ── Response modification ─────────────────────────────────────
        t1k_extra_header   on;
        t1k_extra_body     on;
        t1k_extra_body_types text/html application/json;

        # ── Source / destination overrides ────────────────────────────
        t1k_src_ip   $remote_addr;
        t1k_src_port $remote_port;
        t1k_dst_ip   $server_addr;
        t1k_dst_port $server_port;

        # ── Logging & stats ───────────────────────────────────────────
        t1k_ulog  1;
        t1k_stat  1;

        location / {
            proxy_pass http://backend;
        }

        # Request detection service location (internal)
        location @t1k_detect {
            internal;
            t1k_pass 127.0.0.1:9000;
            t1k_connect_timeout 3s;
            t1k_read_timeout    3s;
            t1k_next_upstream   error timeout;
        }

        # Response detection service location (internal)
        location @tx_detect {
            internal;
            tx_pass 127.0.0.1:9000;
        }

        # Block page
        location @t1k_block {
            internal;
            default_type application/json;
            return 403 '{"success":false,"message":"Blocked by SafeLine WAF"}';
        }
    }

    # Apply t1k_intercept to every server above this directive
    foreach_server_include /etc/nginx/t1k_server.conf;
}
```

`/etc/nginx/t1k_server.conf`:
```nginx
t1k_intercept @t1k_detect;
t1k_error_page 403 @t1k_block;
```

---

## Directive reference

### Request detection

| Directive | Syntax | Default | Context |
|-----------|--------|---------|---------|
| `t1k_intercept` | `uri \| off` | `off` | http, server, location |
| `t1k_error_page` | `status_code uri` | `403 default` | http, server, location |
| `t1k_pass` | `address:port` | — | location |
| `t1k_bind` | `address [transparent] \| off` | — | http, server, location |
| `t1k_body_size` | `size` | `0` (unlimited) | http, server, location |
| `t1k_buffer_size` | `size` | pagesize | http, server, location |
| `t1k_connect_timeout` | `time` | `10s` | http, server, location |
| `t1k_send_timeout` | `time` | `10s` | http, server, location |
| `t1k_read_timeout` | `time` | `10s` | http, server, location |
| `t1k_next_upstream` | `error\|timeout\|invalid_response\|off` | `error timeout` | http, server, location |

### Response detection

| Directive | Syntax | Default | Context |
|-----------|--------|---------|---------|
| `tx_intercept` | `uri \| off` | `off` | http, server, location |
| `tx_error_page` | `status_code uri` | `403 default` | http, server, location |
| `tx_pass` | `address:port` | — | location |
| `tx_bind` | `address [transparent] \| off` | — | http, server, location |
| `tx_body_size` | `size` | `4k` | http, server, location |
| `tx_buffer_size` | `size` | pagesize | http, server, location |
| `tx_connect_timeout` | `time` | `10s` | http, server, location |
| `tx_send_timeout` | `time` | `10s` | http, server, location |
| `tx_read_timeout` | `time` | `10s` | http, server, location |
| `tx_next_upstream` | `error\|timeout\|invalid_response\|off` | `error timeout` | http, server, location |

### Response modification

| Directive | Syntax | Default | Context |
|-----------|--------|---------|---------|
| `t1k_extra_header` | `on \| off` | `off` | http, server, location |
| `t1k_extra_body` | `on \| off` | `off` | http, server, location |
| `t1k_extra_body_types` | `mime-type ...` | `text/html` | http, server, location |

### Miscellaneous

| Directive | Syntax | Default | Context |
|-----------|--------|---------|---------|
| `t1k_ulog` | `number \| off` | `off` | http, server, location |
| `t1k_stat` | `number \| off` | `off` | http, server, location |
| `t1k_src_ip` | `value` | — | http, server, location |
| `t1k_src_port` | `value` | — | http, server, location |
| `t1k_dst_ip` | `value` | — | http, server, location |
| `t1k_dst_port` | `value` | — | http, server, location |
| `foreach_server` | `{ ... }` | — | http |
| `foreach_server_include` | `file` | — | http |

---

## Extra metadata format

The `EXTRA` section sent to the detection service is a newline-separated
`Key:Value` list:

```
Scheme:http
ProxyName:nginx-t1k
RemoteAddr:1.2.3.4
RemotePort:12345
LocalAddr:example.com
LocalPort:80
UUID:550e8400-e29b-41d4-a716-446655440000
HasRspIfOK:n
HasRspIfBlock:n
ReqBeginTime:1715200000000
```

The `t1k_src_ip` / `t1k_src_port` / `t1k_dst_ip` / `t1k_dst_port`
directives override `RemoteAddr` / `RemotePort` / `LocalAddr` / `LocalPort`
respectively and accept nginx variables (e.g. `$http_x_forwarded_for`).

---

## License

Apache 2.0
