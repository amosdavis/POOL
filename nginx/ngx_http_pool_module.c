#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include "../linux/pool_sockopt.h"

/* Read the downstream socket after HTTP parsing. Never probe the upstream
 * keepalive connection or infer authentication from a pending ULP. */
static ngx_int_t
ngx_http_pool_version(ngx_http_request_t *r, ngx_http_variable_value_t *v,
                      uintptr_t data)
{
    int version = 0;
    socklen_t len = sizeof(version);
    u_char *value;

    ngx_str_set(v, "0");
    v->valid = 1;
    v->no_cacheable = 0;
    v->not_found = 0;

    if (getsockopt(r->connection->fd, IPPROTO_TCP, TCP_POOL_VERSION,
                   &version, &len) != 0) {
        if (ngx_errno != ENOPROTOOPT) {
            ngx_str_set(v, "error");
        }
        return NGX_OK;
    }
    if (len != sizeof(version) || version < 0 || version > 255) {
        ngx_str_set(v, "error");
        return NGX_OK;
    }
    if (version == 0) {
        return NGX_OK;
    }
    value = ngx_pnalloc(r->pool, NGX_INT_T_LEN);
    if (value == NULL) {
        return NGX_ERROR;
    }
    v->len = ngx_sprintf(value, "%d", version) - value;
    v->data = value;
    return NGX_OK;
}

static ngx_int_t
ngx_http_pool_register(ngx_conf_t *cf)
{
    ngx_str_t name = ngx_string("pool_transport");
    ngx_http_variable_t *var = ngx_http_add_variable(cf, &name, 0);

    if (var == NULL) {
        return NGX_ERROR;
    }
    var->get_handler = ngx_http_pool_version;
    return NGX_OK;
}

static ngx_http_module_t ngx_http_pool_ctx = {
    ngx_http_pool_register, NULL, NULL, NULL, NULL, NULL, NULL, NULL
};

ngx_module_t ngx_http_pool_module = {
    NGX_MODULE_V1,
    &ngx_http_pool_ctx, NULL, NGX_HTTP_MODULE,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    NGX_MODULE_V1_PADDING
};
