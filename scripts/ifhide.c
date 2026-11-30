/* LD_PRELOAD: getifaddrs/if_nameindex only return lo + eth0.
 *
 * Apple mdnsd in the OrbStack host netns otherwise registers docker0/br-*
 * and rejects LAN packets (interface mismatch). Vendor central_service
 * then hangs in DNSServiceRegister. 202 only has br-lan+lo.
 *
 * Do not interpose socket(): AF_NETLINK probes then sit in SuppressProbes
 * and DNSServiceRegister never completes.
 *
 * S99 keeps 192.168.1.206/31 so the kernel does not treat 202 as on-link
 * (a /30 once did, and also on-linked .204-.207; /31 claims only .206/.207).
 * mdnsd still checks the advertised netmask. eth0 is 192.168.139.2/24 in
 * the OrbStack VM, so src 192.168.1.202 is "interface mismatch" and
 * official election never sees the live 主 (live mdnsd: Accepted 0).
 * Present eth0 IPv4 prefixes stricter than /16 as /16 to mdnsd only.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdint.h>
#include <string.h>

static int keep(const char *n)
{
    if (n == NULL) {
        return 0;
    }
    return strcmp(n, "lo") == 0 || strcmp(n, "eth0") == 0;
}

static int drop_ifa(const struct ifaddrs *cur)
{
    if (cur == NULL || !keep(cur->ifa_name)) {
        return 1;
    }
    if (strcmp(cur->ifa_name, "eth0") == 0
        && cur->ifa_addr != NULL && cur->ifa_addr->sa_family == AF_INET
        && ntohl(((struct sockaddr_in *)cur->ifa_addr)->sin_addr.s_addr)
            == 0xc0a88b02u) {
        /* 192.168.139.2: observer reflects here; listing it makes
         * mdnsd check src 192.168.1.202 against 139.2/24. */
        return 1;
    }
    return 0;
}

static void widen_eth0_v4(struct ifaddrs *ifa)
{
    struct sockaddr_in *addr;
    struct sockaddr_in *mask;
    uint32_t m;
    unsigned bits;

    if (ifa == NULL || ifa->ifa_name == NULL || strcmp(ifa->ifa_name, "eth0") != 0) {
        return;
    }
    if (ifa->ifa_addr == NULL || ifa->ifa_addr->sa_family != AF_INET) {
        return;
    }
    if (ifa->ifa_netmask == NULL || ifa->ifa_netmask->sa_family != AF_INET) {
        return;
    }
    mask = (struct sockaddr_in *)ifa->ifa_netmask;
    m = ntohl(mask->sin_addr.s_addr);
    bits = 0;
    while (bits < 32 && (m & (1u << (31 - bits)))) {
        bits++;
    }
    if (bits <= 16 || bits >= 32) {
        return;
    }
    mask->sin_addr.s_addr = htonl(0xffff0000u);
    if ((ifa->ifa_flags & IFF_POINTOPOINT) == 0
        && ifa->ifa_broadaddr != NULL
        && ifa->ifa_broadaddr->sa_family == AF_INET) {
        addr = (struct sockaddr_in *)ifa->ifa_addr;
        ((struct sockaddr_in *)ifa->ifa_broadaddr)->sin_addr.s_addr =
            htonl((ntohl(addr->sin_addr.s_addr) & 0xffff0000u) | 0xffffu);
    }
}

static void swap_ifa_identity(struct ifaddrs *a, struct ifaddrs *b)
{
    /* Copy every field except ifa_next so the malloc head pointer stays
     * the pointer freeifaddrs will free. */
    char *name = a->ifa_name;
    unsigned int flags = a->ifa_flags;
    struct sockaddr *addr = a->ifa_addr;
    struct sockaddr *mask = a->ifa_netmask;
    struct sockaddr *broad = a->ifa_broadaddr;
    void *data = a->ifa_data;

    a->ifa_name = b->ifa_name;
    a->ifa_flags = b->ifa_flags;
    a->ifa_addr = b->ifa_addr;
    a->ifa_netmask = b->ifa_netmask;
    a->ifa_broadaddr = b->ifa_broadaddr;
    a->ifa_data = b->ifa_data;

    b->ifa_name = name;
    b->ifa_flags = flags;
    b->ifa_addr = addr;
    b->ifa_netmask = mask;
    b->ifa_broadaddr = broad;
    b->ifa_data = data;
}

static struct ifaddrs *filter_ifaddrs(struct ifaddrs *all)
{
    struct ifaddrs *keep;
    struct ifaddrs *prev;
    struct ifaddrs *cur;

    if (all == NULL) {
        return NULL;
    }
    keep = all;
    while (keep != NULL && drop_ifa(keep)) {
        keep = keep->ifa_next;
    }
    if (keep == NULL) {
        /* Nothing to show. Return NULL so callers never see ifa_name == NULL;
         * getifaddrs() frees `all` when filter_ifaddrs returns NULL. */
        return NULL;
    }
    if (keep != all) {
        /* glibc and musl freeifaddrs are free(head). Unlinking the first
         * node and returning a later one is heap corruption when docker0
         * is listed before lo/eth0. Swap so the malloc pointer stays. */
        swap_ifa_identity(all, keep);
    }
    widen_eth0_v4(all);
    prev = all;
    cur = all->ifa_next;
    while (cur != NULL) {
        struct ifaddrs *next = cur->ifa_next;
        if (!drop_ifa(cur)) {
            widen_eth0_v4(cur);
            prev = cur;
        } else {
            prev->ifa_next = next;
        }
        cur = next;
    }
    return all;
}

int getifaddrs(struct ifaddrs **ifap)
{
    static int (*real_getifaddrs)(struct ifaddrs **) = 0;
    int (*fn)(struct ifaddrs **);
    struct ifaddrs *all = NULL;
    struct ifaddrs *filtered;
    int rc;

    if (ifap == NULL) {
        errno = EINVAL;
        return -1;
    }
    fn = __atomic_load_n(&real_getifaddrs, __ATOMIC_ACQUIRE);
    if (fn == 0) {
        fn = (int (*)(struct ifaddrs **))dlsym(RTLD_NEXT, "getifaddrs");
        if (fn != 0) {
            __atomic_store_n(&real_getifaddrs, fn, __ATOMIC_RELEASE);
        }
    }
    if (fn == 0) {
        errno = ENOSYS;
        return -1;
    }
    rc = fn(&all);
    if (rc != 0) {
        *ifap = all;
        return rc;
    }
    filtered = filter_ifaddrs(all);
    if (filtered == NULL && all != NULL) {
        freeifaddrs(all);
    }
    *ifap = filtered;
    return 0;
}

struct if_nameindex *if_nameindex(void)
{
    static struct if_nameindex *(*real_if_nameindex)(void) = 0;
    struct if_nameindex *(*fn)(void);
    struct if_nameindex *all;
    struct if_nameindex *p;
    unsigned int w = 0;

    fn = __atomic_load_n(&real_if_nameindex, __ATOMIC_ACQUIRE);
    if (fn == 0) {
        fn = (struct if_nameindex *(*)(void))dlsym(RTLD_NEXT, "if_nameindex");
        if (fn != 0) {
            __atomic_store_n(&real_if_nameindex, fn, __ATOMIC_RELEASE);
        }
    }
    if (fn == 0) {
        errno = ENOSYS;
        return NULL;
    }
    all = fn();
    if (all == NULL) {
        return NULL;
    }
    for (p = all; p->if_name != NULL; p++) {
        if (keep(p->if_name)) {
            all[w++] = *p;
        }
    }
    all[w].if_index = 0;
    all[w].if_name = NULL;
    return all;
}

#ifdef TEST_IFHIDE
#include <stdio.h>
#include <stdlib.h>

/* Host-side unittest of widen_eth0_v4. Live xh_mdnsd (aarch64 libifhide.so)
 * was the reason: src 192.168.1.202 vs eth0 192.168.139.2/24 is mismatch
 * until the mask is /16. Do not compile the .so with TEST_IFHIDE. */

static uint32_t prefix_mask(unsigned bits)
{
    if (bits == 0) {
        return 0;
    }
    if (bits >= 32) {
        return 0xffffffffu;
    }
    return (~0u) << (32 - bits);
}

static int check_eth0(unsigned bits_in, uint32_t want)
{
    struct ifaddrs ifa;
    struct sockaddr_in addr;
    struct sockaddr_in mask;
    struct sockaddr_in bcast;
    uint32_t got;

    memset(&ifa, 0, sizeof ifa);
    memset(&addr, 0, sizeof addr);
    memset(&mask, 0, sizeof mask);
    memset(&bcast, 0, sizeof bcast);
    ifa.ifa_name = "eth0";
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(0xc0a88b02u);
    mask.sin_family = AF_INET;
    mask.sin_addr.s_addr = htonl(prefix_mask(bits_in));
    bcast.sin_family = AF_INET;
    ifa.ifa_addr = (struct sockaddr *)&addr;
    ifa.ifa_netmask = (struct sockaddr *)&mask;
    ifa.ifa_broadaddr = (struct sockaddr *)&bcast;
    widen_eth0_v4(&ifa);
    got = ntohl(mask.sin_addr.s_addr);
    if (got != want) {
        fprintf(stderr, "FAIL eth0 /%u: mask 0x%08x want 0x%08x\n",
                bits_in, got, want);
        return 1;
    }
    return 0;
}

static int check_other(void)
{
    struct ifaddrs ifa;
    struct sockaddr_in addr;
    struct sockaddr_in mask;
    uint32_t before;

    memset(&ifa, 0, sizeof ifa);
    memset(&addr, 0, sizeof addr);
    memset(&mask, 0, sizeof mask);
    ifa.ifa_name = "docker0";
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(0xac110001u);
    mask.sin_family = AF_INET;
    mask.sin_addr.s_addr = htonl(0xffffff00u);
    ifa.ifa_addr = (struct sockaddr *)&addr;
    ifa.ifa_netmask = (struct sockaddr *)&mask;
    before = ntohl(mask.sin_addr.s_addr);
    widen_eth0_v4(&ifa);
    if (ntohl(mask.sin_addr.s_addr) != before) {
        fprintf(stderr, "FAIL docker0 mask was changed\n");
        return 1;
    }
    return 0;
}

static int check_keep(void)
{
    if (!keep("lo") || !keep("eth0")) {
        fprintf(stderr, "FAIL keep dropped lo or eth0\n");
        return 1;
    }
    if (keep("br-lan") || keep("xh-lan0") || keep("docker0") || keep("br-0")
        || keep(NULL)) {
        fprintf(stderr, "FAIL keep leaked a non-whitelist iface\n");
        return 1;
    }
    return 0;
}

static int check_drop_139(void)
{
    struct ifaddrs ifa;
    struct sockaddr_in addr;

    memset(&ifa, 0, sizeof ifa);
    memset(&addr, 0, sizeof addr);
    ifa.ifa_name = "eth0";
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(0xc0a88b02u);
    ifa.ifa_addr = (struct sockaddr *)&addr;
    if (!drop_ifa(&ifa)) {
        fprintf(stderr, "FAIL 192.168.139.2 on eth0 was not skipped\n");
        return 1;
    }
    addr.sin_addr.s_addr = htonl(0xc0a801ceu);
    if (drop_ifa(&ifa)) {
        fprintf(stderr, "FAIL 192.168.1.206 on eth0 was dropped\n");
        return 1;
    }
    ifa.ifa_name = "br-lan";
    if (!drop_ifa(&ifa)) {
        fprintf(stderr, "FAIL br-lan was not dropped\n");
        return 1;
    }
    ifa.ifa_name = "xh-lan0";
    if (!drop_ifa(&ifa)) {
        fprintf(stderr, "FAIL xh-lan0 was not dropped\n");
        return 1;
    }
    return 0;
}

static int check_filter_keeps_malloc_head(void)
{
    struct ifaddrs docker0;
    struct ifaddrs eth0;
    struct ifaddrs lo;
    struct sockaddr_in eth_addr;
    struct ifaddrs *head;
    struct ifaddrs *p;
    int saw_docker = 0;
    int saw_eth = 0;
    int saw_lo = 0;
    int n = 0;

    memset(&docker0, 0, sizeof docker0);
    memset(&eth0, 0, sizeof eth0);
    memset(&lo, 0, sizeof lo);
    memset(&eth_addr, 0, sizeof eth_addr);
    docker0.ifa_name = "docker0";
    eth0.ifa_name = "eth0";
    eth_addr.sin_family = AF_INET;
    eth_addr.sin_addr.s_addr = htonl(0xc0a801ceu);
    eth0.ifa_addr = (struct sockaddr *)&eth_addr;
    lo.ifa_name = "lo";
    docker0.ifa_next = &eth0;
    eth0.ifa_next = &lo;

    head = filter_ifaddrs(&docker0);
    if (head != &docker0) {
        fprintf(stderr, "FAIL filter returned a non-head pointer\n");
        return 1;
    }
    for (p = head; p != NULL; p = p->ifa_next) {
        n++;
        if (p->ifa_name != NULL && strcmp(p->ifa_name, "docker0") == 0) {
            saw_docker = 1;
        }
        if (p->ifa_name != NULL && strcmp(p->ifa_name, "eth0") == 0) {
            saw_eth = 1;
        }
        if (p->ifa_name != NULL && strcmp(p->ifa_name, "lo") == 0) {
            saw_lo = 1;
        }
    }
    if (saw_docker || !saw_eth || !saw_lo || n != 2) {
        fprintf(stderr, "FAIL filter walk docker=%d eth0=%d lo=%d n=%d\n",
                saw_docker, saw_eth, saw_lo, n);
        return 1;
    }
    return 0;
}

static int check_filter_lo_first_unchanged_head(void)
{
    struct ifaddrs lo;
    struct ifaddrs docker0;
    struct ifaddrs *head;

    memset(&lo, 0, sizeof lo);
    memset(&docker0, 0, sizeof docker0);
    lo.ifa_name = "lo";
    docker0.ifa_name = "docker0";
    lo.ifa_next = &docker0;
    head = filter_ifaddrs(&lo);
    if (head != &lo) {
        fprintf(stderr, "FAIL lo-first filter moved the head pointer\n");
        return 1;
    }
    if (head->ifa_name == NULL || strcmp(head->ifa_name, "lo") != 0) {
        fprintf(stderr, "FAIL lo-first filter lost lo\n");
        return 1;
    }
    if (head->ifa_next != NULL) {
        fprintf(stderr, "FAIL lo-first filter leaked a dropped iface\n");
        return 1;
    }
    return 0;
}

int main(void)
{
    int rc = 0;
    uint32_t src = 0xc0a801cau;
    uint32_t dst = 0xc0a88b02u;

    rc |= check_eth0(24, 0xffff0000u);
    rc |= check_eth0(30, 0xffff0000u);
    rc |= check_eth0(31, 0xffff0000u);
    rc |= check_eth0(20, 0xffff0000u);
    rc |= check_eth0(16, 0xffff0000u);
    rc |= check_eth0(8, 0xff000000u);
    rc |= check_other();
    rc |= check_keep();
    rc |= check_drop_139();
    rc |= check_filter_keeps_malloc_head();
    rc |= check_filter_lo_first_unchanged_head();
    if ((src & 0xffff0000u) != (dst & 0xffff0000u)) {
        fprintf(stderr, "FAIL /16 does not put 192.168.1.202 and 192.168.139.2 "
                        "in the same subnet\n");
        rc = 1;
    }
    if ((src & 0xffffff00u) == (dst & 0xffffff00u)) {
        fprintf(stderr, "FAIL /24 unexpectedly matches 202 vs 139.2\n");
        rc = 1;
    }
    if (rc == 0) {
        puts("ifhide widen /16 ok");
    }
    return rc;
}
#endif
