# POOL transport reporting for nginx

Build the module with the headers and configure options for the deployed
nginx binary. On Ubuntu with a compatible nginx build, install nginx-dev
and copy /usr/share/nginx/src into a temporary build directory. Run these
commands in that directory with the POOL checkout in /opt/pool.

```sh
./configure --with-compat --with-http_realip_module --with-http_dav_module \
  --add-dynamic-module=/opt/pool/nginx
make -f objs/Makefile modules
install -m 0644 objs/ngx_http_pool_module.so /usr/lib/nginx/modules/
```

Load the module in the main nginx context. Use the variable on the HTTP
listener that receives the original client connection.

```nginx
load_module /usr/lib/nginx/modules/ngx_http_pool_module.so;
# In the proxy location
# proxy_set_header X-Pool-Transport $pool_transport;
```

The variable reads TCP_POOL_VERSION from linux/pool_sockopt.h after nginx
has parsed an HTTP request. The kernel returns a native int holding the wire
version for an established POOL takeover session. Plain TCP, unsupported
kernels and sockets without an active session yield 0 in nginx. Unexpected
query errors yield error. A positive result describes the current downstream
socket only. Restrict the upstream listener to nginx and overwrite any
incoming transport header on every proxy path.

Run nginx -t before restarting. Rebuild the dynamic module when upgrading
nginx and install the matching pool.ko with any-port takeover enabled.
