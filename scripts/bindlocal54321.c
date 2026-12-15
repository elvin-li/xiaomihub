/* LD_PRELOAD: bind(INADDR_ANY, 54321) -> 127.0.0.1:54321.
 *
 * Vendor miio_client otherwise owns UDP 0.0.0.0:54321; OrbStack then
 * publishes *:54321 and a Mac hello to 192.168.1.206:54321 times out.
 * Rewrite only AF_INET INADDR_ANY port 54321. Helper stays on 54322/54323.
 *
 * musl aarch64 (no TEST_BINDLOCAL):
 *   cc -shared -fPIC -O2 -o libbindlocal54321.so bindlocal54321.c -ldl
 * Do not interpose socket().
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

#define BINDLOCAL_PORT 54321

static int rewrite_inaddr_any_54321(const struct sockaddr *addr, socklen_t addrlen,
                                    struct sockaddr_in *out)
{
    const struct sockaddr_in *in;

    if (addr == NULL || out == NULL) {
        return 0;
    }
    if (addrlen < (socklen_t)sizeof(struct sockaddr_in)) {
        return 0;
    }
    if (addr->sa_family != AF_INET) {
        return 0;
    }
    in = (const struct sockaddr_in *)addr;
    if (in->sin_addr.s_addr != htonl(INADDR_ANY)) {
        return 0;
    }
    if (in->sin_port != htons(BINDLOCAL_PORT)) {
        return 0;
    }
    *out = *in;
    out->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return 1;
}

int bind(int sockfd, const struct sockaddr *addr, socklen_t addrlen)
{
    static int (*real_bind)(int, const struct sockaddr *, socklen_t) = 0;
    int (*fn)(int, const struct sockaddr *, socklen_t);
    struct sockaddr_in rewritten;
    const struct sockaddr *use = addr;
    socklen_t use_len = addrlen;

    fn = __atomic_load_n(&real_bind, __ATOMIC_ACQUIRE);
    if (fn == 0) {
#ifdef TEST_BINDLOCAL_NULL_DLSYM
        /* Host unittest of the missing-symbol path. Do not set in the .so. */
#else
        fn = (int (*)(int, const struct sockaddr *, socklen_t))
            dlsym(RTLD_NEXT, "bind");
        if (fn != 0) {
            __atomic_store_n(&real_bind, fn, __ATOMIC_RELEASE);
        }
#endif
    }
    if (fn == 0) {
        /* Same as ifhide getifaddrs: a NULL from dlsym must not be called. */
        errno = ENOSYS;
        return -1;
    }
    if (rewrite_inaddr_any_54321(addr, addrlen, &rewritten)) {
        use = (const struct sockaddr *)&rewritten;
        use_len = (socklen_t)sizeof rewritten;
    }
    return fn(sockfd, use, use_len);
}

#ifdef TEST_BINDLOCAL
#include <stdio.h>
#include <unistd.h>

/* Host-side unittest of the rewrite. Do not compile the .so with
 * TEST_BINDLOCAL. Live bind uses the interposed bind() in this file. */

static void fill_v4(struct sockaddr_in *in, uint32_t host, unsigned port)
{
    memset(in, 0, sizeof *in);
    in->sin_family = AF_INET;
    in->sin_addr.s_addr = htonl(host);
    in->sin_port = htons((uint16_t)port);
}

#ifndef TEST_BINDLOCAL_NULL_DLSYM
static int expect_rewrite(uint32_t host, unsigned port, int want)
{
    struct sockaddr_in in;
    struct sockaddr_in out;
    int got;

    fill_v4(&in, host, port);
    memset(&out, 0x5a, sizeof out);
    got = rewrite_inaddr_any_54321((const struct sockaddr *)&in, sizeof in, &out);
    if (got != want) {
        fprintf(stderr, "FAIL rewrite %u.%u.%u.%u:%u -> %d want %d\n",
                (host >> 24) & 0xffu, (host >> 16) & 0xffu,
                (host >> 8) & 0xffu, host & 0xffu, port, got, want);
        return 1;
    }
    if (want && (out.sin_family != AF_INET
                 || out.sin_port != htons(BINDLOCAL_PORT)
                 || out.sin_addr.s_addr != htonl(INADDR_LOOPBACK))) {
        fprintf(stderr, "FAIL rewrite result is not 127.0.0.1:%u\n", BINDLOCAL_PORT);
        return 1;
    }
    return 0;
}

static int check_v6_untouched(void)
{
    struct sockaddr_in6 in6;
    struct sockaddr_in out;

    memset(&in6, 0, sizeof in6);
    memset(&out, 0, sizeof out);
    in6.sin6_family = AF_INET6;
    in6.sin6_port = htons(BINDLOCAL_PORT);
    if (rewrite_inaddr_any_54321((const struct sockaddr *)&in6, sizeof in6, &out)) {
        fprintf(stderr, "FAIL AF_INET6 was rewritten\n");
        return 1;
    }
    return 0;
}

static int live_bind_check(void)
{
    int s;
    struct sockaddr_in req;
    struct sockaddr_in got;
    socklen_t glen;
    int on = 1;

    s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) {
        perror("socket");
        return 1;
    }
    (void)setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
    fill_v4(&req, INADDR_ANY, BINDLOCAL_PORT);
    if (bind(s, (const struct sockaddr *)&req, sizeof req) != 0) {
        fprintf(stderr, "bindlocal live skip: %s\n", strerror(errno));
        (void)close(s);
        return 0;
    }
    glen = sizeof got;
    memset(&got, 0, sizeof got);
    if (getsockname(s, (struct sockaddr *)&got, &glen) != 0) {
        perror("getsockname");
        (void)close(s);
        return 1;
    }
    (void)close(s);
    if (got.sin_family != AF_INET
        || got.sin_addr.s_addr != htonl(INADDR_LOOPBACK)
        || got.sin_port != htons(BINDLOCAL_PORT)) {
        fprintf(stderr, "FAIL live bind became %s:%u\n",
                inet_ntoa(got.sin_addr), (unsigned)ntohs(got.sin_port));
        return 1;
    }
    puts("bindlocal live 127.0.0.1:54321 ok");
    return 0;
}
#endif

#ifdef TEST_BINDLOCAL_NULL_DLSYM
static int null_dlsym_check(void)
{
    int s;
    struct sockaddr_in req;

    s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) {
        perror("socket");
        return 1;
    }
    fill_v4(&req, INADDR_ANY, BINDLOCAL_PORT);
    errno = 0;
    if (bind(s, (const struct sockaddr *)&req, sizeof req) != -1) {
        fprintf(stderr, "FAIL null dlsym bind succeeded\n");
        (void)close(s);
        return 1;
    }
    if (errno != ENOSYS) {
        fprintf(stderr, "FAIL null dlsym errno %d want ENOSYS\n", errno);
        (void)close(s);
        return 1;
    }
    (void)close(s);
    puts("bindlocal null dlsym ok");
    return 0;
}
#endif

int main(void)
{
#ifdef TEST_BINDLOCAL_NULL_DLSYM
    return null_dlsym_check();
#else
    int rc = 0;

    rc |= expect_rewrite(INADDR_ANY, 54321, 1);
    rc |= expect_rewrite(INADDR_ANY, 54322, 0);
    rc |= expect_rewrite(INADDR_ANY, 54323, 0);
    rc |= expect_rewrite(INADDR_LOOPBACK, 54321, 0);
    rc |= expect_rewrite(0xc0a801ceu, 54321, 0);
    rc |= check_v6_untouched();
    if (rc == 0) {
        puts("bindlocal rewrite ok");
        rc |= live_bind_check();
    }
    return rc;
#endif
}
#endif
