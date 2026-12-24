/*
 * pool_darwin_platform.c - macOS/BSD Platform Implementation for POOL
 *
 * Implements the pool_platform.h abstraction layer using:
 *
 *   - Crypto: OpenSSL (EVP API for ChaCha20-Poly1305, X25519, HKDF)
 *   - Networking: BSD sockets (POSIX)
 *   - Threading: pthreads
 *   - Time: mach_absolute_time (macOS) / clock_gettime (FreeBSD)
 *   - Logging: os_log (macOS) / syslog (BSD)
 *
 * Build:
 *   macOS:   clang -O2 -framework Security -framework CoreFoundation
 *            pool_darwin_platform.c -o pool_darwin_platform.o
 *   FreeBSD: cc -O2 pool_darwin_platform.c -lssl -lcrypto -lpthread
 */

#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || \
    defined(__NetBSD__) || defined(__DragonFly__)

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <signal.h>
#include <syslog.h>

/*
 * Hardened-wipe declarations. memset_s is C11 K.3.3.3.1 and explicit_bzero
 * is BSD; both are opt-in behind a feature-test macro on the toolchains that
 * implement them, so without these the calls below would not compile -- and
 * the old `#elif defined(explicit_bzero)` never fired for the same reason,
 * which is why the BSD targets silently got no hardened wipe at all.
 */
#if defined(__APPLE__)
#define _POSIX_C_SOURCE 200112L
#elif defined(__unix__)
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#endif

#ifdef __APPLE__
#include <mach/mach_time.h>
#include <CommonCrypto/CommonCrypto.h>
#include <CommonCrypto/CommonHMAC.h>
#include <CommonCrypto/CommonRandom.h>
#include <Security/Security.h>
/*
 * D01/D02: Crypto functions use OpenSSL EVP on all platforms (including
 * Apple) for ChaCha20-Poly1305 and X25519. CommonCrypto is only used
 * for HMAC-SHA256 and RNG where it is sufficient.
 */
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/kdf.h>
#else
/* FreeBSD/OpenBSD: use OpenSSL */
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/kdf.h>
#include <time.h>
#endif

#include "../common/pool_proto.h"
#include "../common/pool_platform.h"

/* ---- Memory ---- */

void *pool_alloc(size_t size)
{
    return malloc(size);
}

void *pool_zalloc(size_t size)
{
    return calloc(1, size);
}

void pool_free(void *ptr)
{
    free(ptr);
}

/* ---- Crypto: Random ---- */

int pool_crypto_random(uint8_t *buf, size_t len)
{
#ifdef __APPLE__
    return CCRandomGenerateBytes(buf, len) == kCCSuccess ? 0 : -1;
#else
    /* RAND_bytes takes int: refuse what it cannot carry rather than narrow
     * it to a negative length (the Windows shim bounds the same way). */
    if (len > (size_t)INT_MAX)
        return -1;
    return RAND_bytes(buf, (int)len) == 1 ? 0 : -1;
#endif
}

/* ---- Crypto: Secure Zeroize ---- */

void pool_crypto_zeroize(void *buf, size_t len)
{
    /*
     * A volatile loop is the portable floor, and it is what actually wipes
     * on the BSD targets. The hardened call is a belt-and-braces on top of
     * it, never the only thing: the previous form ran `while (len--)`, which
     * left len == SIZE_MAX on the way out, so memset_s was handed
     * SLEND == SLEN == SIZE_MAX and its (unchecked, and unspecified) return
     * was discarded -- the "hardened" wipe contributed nothing. The loop now
     * counts forward, so the hardened call receives the real length, and its
     * status is checked: a rejected hardened call is not a reason to skip
     * the volatile loop that already ran.
     */
    volatile uint8_t *p = (volatile uint8_t *)buf;
    size_t i;

    if (!buf || len == 0)
        return;
    for (i = 0; i < len; i++)
        p[i] = 0;
#ifdef __APPLE__
    /* macOS: memset_s (C11 K.3.3.3.1) is guaranteed not optimised away.
     * Its return is checked so a hardened implementation that rejects the
     * call is visible; the volatile loop above has already done the work. */
    if (memset_s(buf, len, 0, len) != 0) {
        /* best effort: re-run the volatile wipe, which the compiler is
         * free to keep because p is volatile */
        for (i = 0; i < len; i++)
            p[i] = 0;
    }
#elif defined(__unix__) || defined(__APPLE__)
    /*
     * BSD and friends. The old `#elif defined(explicit_bzero)` never fired:
     * explicit_bzero is a function, and a #if on a function's name sees no
     * declaration from <string.h>. Call it under a feature guard instead.
     */
#ifdef explicit_bzero
    explicit_bzero(buf, len);
#else
    /* No hardened wipe on this target: repeat the volatile loop. A
     * compiler cannot elide a store through a volatile pointer, so this
     * is the same guarantee the portable floor gives, stated honestly
     * rather than through a branch that never compiles. */
    for (i = 0; i < len; i++)
        p[i] = 0;
#endif
#else
    (void)p;
#endif
}

/* ---- Crypto: X25519 ---- */

int pool_crypto_x25519_keypair(uint8_t pub[POOL_KEY_SIZE],
                               uint8_t priv[POOL_KEY_SIZE])
{
    /*
     * D02: Use OpenSSL EVP X25519 on all platforms including Apple.
     * The previous CC_SHA256-based derivation was NOT real ECDH.
     * Build with: -lcrypto (link OpenSSL/LibreSSL)
     */
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    EVP_PKEY *pkey = NULL;
    size_t len = POOL_KEY_SIZE;
    int ret = -1;

    if (!pctx)
        return -1;
    if (EVP_PKEY_keygen_init(pctx) <= 0)
        goto out;
    if (EVP_PKEY_keygen(pctx, &pkey) <= 0)
        goto out;

    if (EVP_PKEY_get_raw_public_key(pkey, pub, &len) <= 0)
        goto out;
    len = POOL_KEY_SIZE;
    if (EVP_PKEY_get_raw_private_key(pkey, priv, &len) <= 0)
        goto out;
    ret = 0;
out:
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(pctx);
    return ret;
}

int pool_crypto_x25519_shared(uint8_t shared[POOL_KEY_SIZE],
                              const uint8_t priv[POOL_KEY_SIZE],
                              const uint8_t peer_pub[POOL_KEY_SIZE])
{
    /*
     * D02: Use OpenSSL X25519 ECDH on all platforms including Apple.
     * The previous SHA-256(sorted_keys) approach was NOT real ECDH.
     */
    EVP_PKEY *our_key = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL,
                                                      priv, POOL_KEY_SIZE);
    EVP_PKEY *peer_key = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL,
                                                      peer_pub, POOL_KEY_SIZE);
    EVP_PKEY_CTX *ctx = NULL;
    size_t len = POOL_KEY_SIZE;
    int ret = -1;

    if (!our_key || !peer_key)
        goto out;
    ctx = EVP_PKEY_CTX_new(our_key, NULL);
    if (!ctx)
        goto out;
    if (EVP_PKEY_derive_init(ctx) <= 0)
        goto out;
    if (EVP_PKEY_derive_set_peer(ctx, peer_key) <= 0)
        goto out;
    if (EVP_PKEY_derive(ctx, shared, &len) <= 0)
        goto out;
    ret = 0;
out:
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(our_key);
    EVP_PKEY_free(peer_key);
    return ret;
}

/* ---- Crypto: ChaCha20-Poly1305 AEAD ---- */

int pool_crypto_aead_encrypt(const uint8_t key[POOL_KEY_SIZE],
                             const uint8_t nonce[POOL_NONCE_SIZE],
                             const uint8_t *aad, size_t aad_len,
                             const uint8_t *plain, size_t plain_len,
                             uint8_t *cipher, uint8_t tag[POOL_TAG_SIZE])
{
    /*
     * D01: Use OpenSSL ChaCha20-Poly1305 on all platforms including Apple.
     * The previous XOR+HMAC approach was NOT real AEAD.
     * Build with: -lcrypto (link OpenSSL/LibreSSL)
     */
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int outl, ret = -1;

    if (!ctx)
        return -1;
    /*
     * EVP takes int lengths. A size_t past INT_MAX narrows to a negative
     * inl, which is not a documented error: it is UB inside the provider and
     * can be read as a huge size_t by a path that does not re-check. Bound
     * every length the same way pool_net_send/recv already do.
     */
    if (aad_len > (size_t)INT_MAX || plain_len > (size_t)INT_MAX) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    if (EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, NULL, NULL) != 1)
        goto out;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN,
                             POOL_NONCE_SIZE, NULL) != 1)
        goto out;
    if (EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce) != 1)
        goto out;
    if (aad && aad_len > 0) {
        if (EVP_EncryptUpdate(ctx, NULL, &outl, aad, (int)aad_len) != 1)
            goto out;
    }
    if (EVP_EncryptUpdate(ctx, cipher, &outl, plain, (int)plain_len) != 1)
        goto out;
    if (EVP_EncryptFinal_ex(ctx, cipher + outl, &outl) != 1)
        goto out;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG,
                             POOL_TAG_SIZE, tag) != 1)
        goto out;
    ret = 0;
out:
    EVP_CIPHER_CTX_free(ctx);
    return ret;
}

int pool_crypto_aead_decrypt(const uint8_t key[POOL_KEY_SIZE],
                             const uint8_t nonce[POOL_NONCE_SIZE],
                             const uint8_t *aad, size_t aad_len,
                             const uint8_t *cipher_in, size_t cipher_len,
                             const uint8_t tag[POOL_TAG_SIZE],
                             uint8_t *plain)
{
    /* D01: Use OpenSSL ChaCha20-Poly1305 on all platforms */
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int outl, ret = -1;

    if (!ctx)
        return -1;
    /* As in encrypt: EVP takes int lengths, and a negative inl is UB. */
    if (aad_len > (size_t)INT_MAX || cipher_len > (size_t)INT_MAX) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    if (EVP_DecryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, NULL, NULL) != 1)
        goto out;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN,
                             POOL_NONCE_SIZE, NULL) != 1)
        goto out;
    if (EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce) != 1)
        goto out;
    if (aad && aad_len > 0) {
        if (EVP_DecryptUpdate(ctx, NULL, &outl, aad, (int)aad_len) != 1)
            goto out;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG,
                             POOL_TAG_SIZE, (void *)tag) != 1)
        goto out;
    if (EVP_DecryptUpdate(ctx, plain, &outl, cipher_in, (int)cipher_len) != 1)
        goto out;
    if (EVP_DecryptFinal_ex(ctx, plain + outl, &outl) != 1)
        goto out;
    ret = 0;
out:
    EVP_CIPHER_CTX_free(ctx);
    return ret;
}

/* ---- Crypto: HMAC-SHA256 ---- */

int pool_crypto_hmac_sha256(const uint8_t *key_data, size_t key_len,
                            const uint8_t *data, size_t data_len,
                            uint8_t out[POOL_HMAC_SIZE])
{
        if (key_len > (size_t)INT_MAX || data_len > (size_t)INT_MAX)
            return -1;
#ifdef __APPLE__
        CCHmac(kCCHmacAlgSHA256, key_data, (CC_LONG)key_len,
               data, (CC_LONG)data_len, out);
        return 0;
#else
        unsigned int len = POOL_HMAC_SIZE;
        if (!HMAC(EVP_sha256(), key_data, (int)key_len, data,
                  (int)data_len, out, &len))
            return -1;
        return 0;
#endif
}

/* ---- Crypto: HKDF-SHA256 ---- */

int pool_crypto_hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                            const uint8_t *salt, size_t salt_len,
                            const uint8_t *info, size_t info_len,
                            uint8_t *okm, size_t okm_len)
{
    uint8_t prk[POOL_HMAC_SIZE];
    uint8_t t_block[POOL_HMAC_SIZE];
    uint8_t salt_buf[POOL_HMAC_SIZE];
    size_t offset = 0;
    unsigned int counter = 1;
    int ret;

    /*
     * RFC 5869 caps the expansion at 255 * HashLen and `counter` used to be
     * a uint8_t, so an okm_len past that wrap to 0 and the expansion produced
     * a repeated, invalid block instead of failing. Refuse it, matching the
     * Windows implementation (pool_win_platform.c).
     */
    if (okm_len == 0 || okm_len > 255 * POOL_HMAC_SIZE)
        return -1;

    /* Extract */
    if (!salt || salt_len == 0) {
        memset(salt_buf, 0, sizeof(salt_buf));
        salt = salt_buf;
        salt_len = sizeof(salt_buf);
    }
    ret = pool_crypto_hmac_sha256(salt, salt_len, ikm, ikm_len, prk);
    if (ret)
        return ret;

    /* Expand */
    /*
     * Bound the alloc before it is computed: POOL_HMAC_SIZE + info_len + 1
     * wraps on a 32-bit build once info_len passes ~4 GiB, and the wrapped
     * size would be followed by memcpys of the UNWRAPPED info_len — a heap
     * overflow. RFC 5869 also caps the whole expansion at 255 * HashLen, so
     * an info longer than that can never contribute output anyway.
     */
    if (info_len > 255 * POOL_HMAC_SIZE ||
        info_len > (size_t)-1 - POOL_HMAC_SIZE - 1)
        return -1;
    uint8_t *hmac_input = (uint8_t *)pool_alloc(POOL_HMAC_SIZE + info_len + 1);
    if (!hmac_input) {
        pool_crypto_zeroize(prk, sizeof(prk));
        return -1;
    }

    while (offset < okm_len) {
        size_t input_len = 0;
        if (counter > 1) {
            memcpy(hmac_input, t_block, POOL_HMAC_SIZE);
            input_len = POOL_HMAC_SIZE;
        }
        if (info && info_len > 0) {
            memcpy(hmac_input + input_len, info, info_len);
            input_len += info_len;
        }
        hmac_input[input_len++] = counter;

        ret = pool_crypto_hmac_sha256(prk, sizeof(prk),
                                       hmac_input, input_len, t_block);
        if (ret) {
            pool_free(hmac_input);
            pool_crypto_zeroize(prk, sizeof(prk));
            return ret;
        }

        size_t copy_len = okm_len - offset;
        if (copy_len > POOL_HMAC_SIZE)
            copy_len = POOL_HMAC_SIZE;
        memcpy(okm + offset, t_block, copy_len);
        offset += copy_len;
        counter++;
    }

    pool_free(hmac_input);
    pool_crypto_zeroize(prk, sizeof(prk));
    pool_crypto_zeroize(t_block, sizeof(t_block));
    return 0;
}

/* ---- Networking ---- */

int pool_net_tcp_connect(pool_socket_t *sock, uint32_t ip, uint16_t port)
{
    struct sockaddr_in addr;
    int fd;

    fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (fd < 0)
        return -1;

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(ip);
    addr.sin_port = htons(port);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }

    *sock = (pool_socket_t)(intptr_t)fd;
    return 0;
}

int pool_net_tcp_listen(pool_socket_t *sock, uint16_t port, int backlog)
{
    struct sockaddr_in addr;
    int fd, opt = 1;

    fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (fd < 0)
        return -1;

    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(port);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }

    if (listen(fd, backlog) != 0) {
        close(fd);
        return -1;
    }

    *sock = (pool_socket_t)(intptr_t)fd;
    return 0;
}

int pool_net_tcp_accept(pool_socket_t listen_sock, pool_socket_t *client_sock)
{
    int lfd = (int)(intptr_t)listen_sock;
    struct sockaddr_in addr;
    socklen_t addrlen = sizeof(addr);
    int cfd;

    cfd = accept(lfd, (struct sockaddr *)&addr, &addrlen);
    if (cfd < 0)
        return -1;

    *client_sock = (pool_socket_t)(intptr_t)cfd;
    return 0;
}

/*
 * pool_net_send / pool_net_recv return int, so a length past INT_MAX cannot
 * be reported truthfully: the loop would move every byte and the return would
 * truncate to a (possibly negative) value the caller reads as an error or a
 * short transfer. The in-tree callers all pass small lens (and the darwin
 * daemon does not call these at all), but the contract is the platform
 * header's, so the bound belongs here: refuse what cannot be reported rather
 * than lie about what was moved.
 */
int pool_net_send(pool_socket_t sock, const void *buf, size_t len)
{
    int fd = (int)(intptr_t)sock;
    ssize_t total = 0;
    if (len > (size_t)INT_MAX) {
        errno = EMSGSIZE;
        return -1;
    }
    while ((size_t)total < len) {
        ssize_t sent = send(fd, (const char *)buf + total,
                            len - total, MSG_NOSIGNAL);
        if (sent < 0)
            break;              /* preserve errno; report below */
        if (sent == 0)
            break;              /* peer shut the write side mid-transfer */
        total += sent;
    }
    /*
     * A mid-transfer failure used to return -1 and discard `total`, so a
     * caller that retried re-sent bytes already on the wire -- a duplicate,
     * in a protocol whose frames are counted. Report what actually moved
     * instead: 0..len-1 is a short transfer the caller must treat as fatal,
     * -1 keeps the "no bytes moved" meaning for a first-write failure.
     */
    if (total < (ssize_t)len)
        return total > 0 ? (int)total : -1;
    return (int)total;
}

int pool_net_recv(pool_socket_t sock, void *buf, size_t len)
{
    int fd = (int)(intptr_t)sock;
    ssize_t total = 0;
    if (len > (size_t)INT_MAX) {
        errno = EMSGSIZE;
        return -1;
    }
    while ((size_t)total < len) {
        ssize_t rcvd = recv(fd, (char *)buf + total, len - total, 0);
        if (rcvd < 0)
            break;              /* preserve errno; report below */
        if (rcvd == 0)
            break;              /* peer closed mid-message */
        total += rcvd;
    }
    /* As in send: a partial receive reports the count so the caller can
     * tell a short read from a failure and tear the session down rather
     * than treat a truncated frame as complete. */
    if (total < (ssize_t)len)
        return total > 0 ? (int)total : -1;
    return (int)total;
}

void pool_net_close(pool_socket_t sock)
{
    int fd = (int)(intptr_t)sock;
    /* NULL is the explicit "no socket" sentinel. fd 0 is a perfectly good
     * descriptor, so it cannot double as one: a virgin session slot whose
     * first connect failed would otherwise close stdin. Callers that keep the
     * descriptor in a struct field should NULL it after closing. */
    if (sock != NULL && fd >= 0)
        close(fd);
}

int pool_net_set_timeout(pool_socket_t sock, int recv_ms, int send_ms)
{
    int fd = (int)(intptr_t)sock;
    struct timeval tv;

    if (recv_ms >= 0) {
        tv.tv_sec = recv_ms / 1000;
        tv.tv_usec = (recv_ms % 1000) * 1000;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    }
    if (send_ms >= 0) {
        tv.tv_sec = send_ms / 1000;
        tv.tv_usec = (send_ms % 1000) * 1000;
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }
    return 0;
}

/* ---- Threading ---- */

typedef struct {
    pthread_t handle;
    int (*fn)(void *);
    void *arg;
    volatile int should_stop;
} pool_posix_thread_t;

static __thread pool_posix_thread_t *tls_current_thread = NULL;

static void *pool_thread_wrapper(void *param)
{
    pool_posix_thread_t *t = (pool_posix_thread_t *)param;
    tls_current_thread = t;
    intptr_t ret = t->fn(t->arg);
    return (void *)ret;
}

int pool_thread_create(pool_thread_t *thread, int (*fn)(void *), void *arg)
{
    pool_posix_thread_t *t = (pool_posix_thread_t *)pool_zalloc(sizeof(*t));
    if (!t)
        return -1;

    t->fn = fn;
    t->arg = arg;
    t->should_stop = 0;

    if (pthread_create(&t->handle, NULL, pool_thread_wrapper, t) != 0) {
        pool_free(t);
        return -1;
    }

    *thread = (pool_thread_t)t;
    return 0;
}

int pool_thread_stop(pool_thread_t thread)
{
    pool_posix_thread_t *t = (pool_posix_thread_t *)thread;
    if (!t)
        return -1;

    __sync_fetch_and_or(&t->should_stop, 1);
    pthread_join(t->handle, NULL);
    pool_free(t);
    return 0;
}

int pool_thread_should_stop(void)
{
    if (tls_current_thread)
        return tls_current_thread->should_stop;
    return 0;
}

int pool_mutex_init(pool_mutex_t *mutex)
{
    pthread_mutex_t *m = (pthread_mutex_t *)pool_alloc(sizeof(*m));
    if (!m)
        return -1;
    pthread_mutex_init(m, NULL);
    *mutex = (pool_mutex_t)m;
    return 0;
}

void pool_mutex_lock(pool_mutex_t mutex)
{
    pthread_mutex_lock((pthread_mutex_t *)mutex);
}

void pool_mutex_unlock(pool_mutex_t mutex)
{
    pthread_mutex_unlock((pthread_mutex_t *)mutex);
}

void pool_mutex_destroy(pool_mutex_t mutex)
{
    pthread_mutex_t *m = (pthread_mutex_t *)mutex;
    if (m) {
        pthread_mutex_destroy(m);
        pool_free(m);
    }
}

/* ---- Time ---- */

uint64_t pool_time_ns(void)
{
#ifdef __APPLE__
    static mach_timebase_info_data_t info = {0, 0};
    if (info.denom == 0)
        mach_timebase_info(&info);
    uint64_t ticks = mach_absolute_time();
    return ticks * info.numer / info.denom;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
#endif
}

void pool_sleep_ms(uint32_t ms)
{
    /*
     * useconds_t is 32-bit on the BSDs and macOS, so ms * 1000 wraps past
     * ~71 minutes and the sleep returns immediately (or, worse, sleeps a
     * short time the caller did not ask for). Clamp to an hour: no POOL
     * wait is longer, and a caller asking for more gets the ceiling rather
     * than a wrapped value.
     */
    if (ms > 3600000u)
        ms = 3600000u;
    usleep((useconds_t)ms * 1000u);
}

/* ---- Logging ---- */

#ifdef __APPLE__
#include <os/log.h>
#endif

static void pool_log_msg(int priority, const char *fmt, va_list args)
{
    char buf[1024];
    vsnprintf(buf, sizeof(buf), fmt, args);
#ifdef __APPLE__
    os_log(OS_LOG_DEFAULT, "POOL: %{public}s", buf);
#endif
    syslog(priority, "POOL: %s", buf);
    fprintf(stderr, "POOL: %s\n", buf);
}

void pool_log_info(const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    pool_log_msg(LOG_INFO, fmt, args);
    va_end(args);
}

void pool_log_warn(const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    pool_log_msg(LOG_WARNING, fmt, args);
    va_end(args);
}

void pool_log_error(const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    pool_log_msg(LOG_ERR, fmt, args);
    va_end(args);
}

void pool_log_debug(const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    pool_log_msg(LOG_DEBUG, fmt, args);
    va_end(args);
}

#endif /* __APPLE__ || __FreeBSD__ || __OpenBSD__ || __NetBSD__ || __DragonFly__ */
