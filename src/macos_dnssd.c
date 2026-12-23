#include <arpa/inet.h>
#include <dns_sd.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

typedef void (*xh_dnssd_peer_fn)(
    int32_t added,
    const char *instance,
    const char *host,
    uint32_t ip_be,
    uint16_t port,
    const uint8_t *txt,
    uint16_t txt_len
);

#define MAX_PENDING_TASKS 32

typedef struct {
    DNSServiceRef ref;
    uint64_t gen;
    char instance[128];
    char host[256];
    uint16_t port;
    uint8_t txt[512];
    uint16_t txt_len;
    uint64_t deadline_ms;
} PendingTask;

static pthread_t g_thread;
static int g_thread_valid = 0;
static pthread_mutex_t g_life_mu = PTHREAD_MUTEX_INITIALIZER;
static atomic_int g_running = 0;
static atomic_int g_stop = 0;

static pthread_mutex_t g_cfg_mu = PTHREAD_MUTEX_INITIALIZER;
static char g_reg_instance[128];
static uint16_t g_reg_port = 18883;
static uint8_t g_txt[512];
static uint16_t g_txt_len = 0;
static int g_txt_dirty = 0;
static xh_dnssd_peer_fn g_on_peer = NULL;

static PendingTask g_tasks[MAX_PENDING_TASKS];
static int g_task_cnt = 0;
static uint64_t g_next_gen = 1;
static int g_wake_fd[2] = {-1, -1};

static void wake_worker(void) {
    pthread_mutex_lock(&g_cfg_mu);
    int fd = g_wake_fd[1];
    if (fd >= 0) {
        uint8_t b = 1;
        ssize_t r = write(fd, &b, 1);
        (void)r;
    }
    pthread_mutex_unlock(&g_cfg_mu);
}

static void close_wake_pipe(void) {
    pthread_mutex_lock(&g_cfg_mu);
    int rfd = g_wake_fd[0];
    int wfd = g_wake_fd[1];
    g_wake_fd[0] = -1;
    g_wake_fd[1] = -1;
    if (rfd >= 0) close(rfd);
    if (wfd >= 0) close(wfd);
    pthread_mutex_unlock(&g_cfg_mu);
}

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static void drop_task(int idx) {
    if (idx < 0 || idx >= g_task_cnt) return;
    if (g_tasks[idx].ref) {
        DNSServiceRefDeallocate(g_tasks[idx].ref);
    }
    if (idx + 1 < g_task_cnt) {
        g_tasks[idx] = g_tasks[g_task_cnt - 1];
    }
    g_task_cnt--;
}

static void DNSSD_API on_addr_info(
    DNSServiceRef sdRef,
    DNSServiceFlags flags,
    uint32_t interfaceIndex,
    DNSServiceErrorType err,
    const char *hostname,
    const struct sockaddr *address,
    uint32_t ttl,
    void *ctx
) {
    (void)interfaceIndex; (void)hostname; (void)ttl; (void)ctx;
    int idx = -1;
    for (int i = 0; i < g_task_cnt; i++) {
        if (g_tasks[i].ref == sdRef) {
            idx = i;
            break;
        }
    }
    if (idx < 0) return;
    if (err == kDNSServiceErr_NoError && (flags & kDNSServiceFlagsAdd) &&
        address && address->sa_family == AF_INET) {
        if (g_on_peer) {
            const struct sockaddr_in *sin = (const struct sockaddr_in *)address;
            uint32_t ip_be = sin->sin_addr.s_addr;
            g_on_peer(1, g_tasks[idx].instance, g_tasks[idx].host, ip_be,
                      g_tasks[idx].port, g_tasks[idx].txt, g_tasks[idx].txt_len);
        }
        drop_task(idx);
    } else if (err != kDNSServiceErr_NoError || !(flags & kDNSServiceFlagsMoreComing)) {
        drop_task(idx);
    }
}

static void DNSSD_API on_resolve(
    DNSServiceRef sdRef,
    DNSServiceFlags flags,
    uint32_t interfaceIndex,
    DNSServiceErrorType err,
    const char *fullname,
    const char *hosttarget,
    uint16_t port_be,
    uint16_t txtLen,
    const unsigned char *txtRecord,
    void *ctx
) {
    (void)flags; (void)fullname; (void)ctx;
    int idx = -1;
    for (int i = 0; i < g_task_cnt; i++) {
        if (g_tasks[i].ref == sdRef) {
            idx = i;
            break;
        }
    }
    if (idx < 0) return;

    if (err == kDNSServiceErr_NoError && hosttarget) {
        PendingTask t;
        memset(&t, 0, sizeof(t));
        snprintf(t.instance, sizeof(t.instance), "%s", g_tasks[idx].instance);
        snprintf(t.host, sizeof(t.host), "%s", hosttarget);
        t.port = ntohs(port_be);
        t.txt_len = txtLen <= sizeof(t.txt) ? txtLen : (uint16_t)sizeof(t.txt);
        if (txtRecord && t.txt_len > 0) {
            memcpy(t.txt, txtRecord, t.txt_len);
        }
        t.deadline_ms = now_ms() + 2000;
        t.gen = g_next_gen++;
        drop_task(idx);

        DNSServiceRef aref = NULL;
        if (g_task_cnt < MAX_PENDING_TASKS) {
            int slot = g_task_cnt;
            g_tasks[slot] = t;
            g_task_cnt++;
            if (DNSServiceGetAddrInfo(&aref, 0, interfaceIndex, kDNSServiceProtocol_IPv4,
                                      g_tasks[slot].host, on_addr_info, NULL) == kDNSServiceErr_NoError && aref) {
                g_tasks[slot].ref = aref;
            } else {
                g_task_cnt--;
            }
        }
    } else {
        drop_task(idx);
    }
}

static void DNSSD_API on_browse(
    DNSServiceRef sdRef,
    DNSServiceFlags flags,
    uint32_t interfaceIndex,
    DNSServiceErrorType err,
    const char *serviceName,
    const char *regtype,
    const char *replyDomain,
    void *ctx
) {
    (void)sdRef; (void)ctx;
    if (err != kDNSServiceErr_NoError || !serviceName) return;

    if (!(flags & kDNSServiceFlagsAdd)) {
        if (g_on_peer) {
            g_on_peer(0, serviceName, "", 0, 0, NULL, 0);
        }
        return;
    }

    if (g_task_cnt >= MAX_PENDING_TASKS) return;
    int slot = g_task_cnt;
    memset(&g_tasks[slot], 0, sizeof(PendingTask));
    snprintf(g_tasks[slot].instance, sizeof(g_tasks[slot].instance), "%s", serviceName);
    g_tasks[slot].deadline_ms = now_ms() + 2000;
    g_tasks[slot].gen = g_next_gen++;
    DNSServiceRef rref = NULL;
    g_task_cnt++;
    if (DNSServiceResolve(&rref, 0, interfaceIndex, serviceName, regtype ? regtype : "_miot-central._tcp",
                          replyDomain ? replyDomain : "local.", on_resolve, NULL) == kDNSServiceErr_NoError && rref) {
        g_tasks[slot].ref = rref;
        wake_worker();
    } else {
        g_task_cnt--;
    }
}

static void *dnssd_worker(void *arg) {
    (void)arg;
    DNSServiceRef reg_ref = NULL;
    DNSServiceRef browse_ref = NULL;

    pthread_mutex_lock(&g_cfg_mu);
    char inst[128];
    uint16_t port = g_reg_port;
    uint8_t txt[512];
    uint16_t tlen = g_txt_len;
    snprintf(inst, sizeof(inst), "%s", g_reg_instance);
    if (tlen > 0 && tlen <= sizeof(txt)) memcpy(txt, g_txt, tlen);
    g_txt_dirty = 0;
    pthread_mutex_unlock(&g_cfg_mu);

    if (inst[0] != '\0' && port > 0) {
        DNSServiceRegister(&reg_ref, 0, 0, inst, "_miot-central._tcp", "local.", NULL,
                           htons(port), tlen, tlen ? txt : NULL, NULL, NULL);
    }
    DNSServiceBrowse(&browse_ref, 0, 0, "_miot-central._tcp", "local.", on_browse, NULL);

    while (!atomic_load(&g_stop)) {
        pthread_mutex_lock(&g_cfg_mu);
        if (g_txt_dirty && reg_ref) {
            uint16_t ntlen = g_txt_len;
            uint8_t ntxt[512];
            if (ntlen > 0 && ntlen <= sizeof(ntxt)) memcpy(ntxt, g_txt, ntlen);
            g_txt_dirty = 0;
            pthread_mutex_unlock(&g_cfg_mu);
            DNSServiceUpdateRecord(reg_ref, NULL, 0, ntlen, ntlen ? ntxt : NULL, 0);
        } else {
            pthread_mutex_unlock(&g_cfg_mu);
        }

        struct pollfd pfds[3 + MAX_PENDING_TASKS];
        DNSServiceRef refs[3 + MAX_PENDING_TASKS];
        uint64_t ref_gens[3 + MAX_PENDING_TASKS];
        int n = 0;
        int wake_pfd_idx = -1;
        pthread_mutex_lock(&g_cfg_mu);
        int wake_rfd = g_wake_fd[0];
        pthread_mutex_unlock(&g_cfg_mu);
        if (wake_rfd >= 0) {
            wake_pfd_idx = n;
            pfds[n] = (struct pollfd){wake_rfd, POLLIN, 0};
            ref_gens[n] = 0;
            refs[n++] = NULL;
        }
        if (reg_ref) {
            int fd = DNSServiceRefSockFD(reg_ref);
            if (fd >= 0) { pfds[n] = (struct pollfd){fd, POLLIN, 0}; ref_gens[n] = 0; refs[n++] = reg_ref; }
        }
        if (browse_ref) {
            int fd = DNSServiceRefSockFD(browse_ref);
            if (fd >= 0) { pfds[n] = (struct pollfd){fd, POLLIN, 0}; ref_gens[n] = 0; refs[n++] = browse_ref; }
        }
        for (int i = 0; i < g_task_cnt && n < 3 + MAX_PENDING_TASKS; i++) {
            int fd = g_tasks[i].ref ? DNSServiceRefSockFD(g_tasks[i].ref) : -1;
            if (fd >= 0) {
                pfds[n] = (struct pollfd){fd, POLLIN, 0};
                ref_gens[n] = g_tasks[i].gen;
                refs[n++] = g_tasks[i].ref;
            }
        }

        if (n == 0) {
            struct timespec slp = {0, 200000000L};
            nanosleep(&slp, NULL);
            continue;
        }

        int timeout_ms = (wake_rfd >= 0) ? -1 : 250;
        if (g_task_cnt > 0) {
            uint64_t tnow = now_ms();
            uint64_t min_rem = 2000;
            for (int i = 0; i < g_task_cnt; i++) {
                uint64_t rem = (g_tasks[i].deadline_ms > tnow) ? (g_tasks[i].deadline_ms - tnow) : 0;
                if (rem < min_rem) min_rem = rem;
            }
            if (timeout_ms < 0 || (int)min_rem < timeout_ms) {
                timeout_ms = (int)min_rem;
            }
        }

        int r = poll(pfds, (nfds_t)n, timeout_ms);
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (r > 0) {
            if (wake_pfd_idx >= 0) {
                short wrev = pfds[wake_pfd_idx].revents;
                if (wrev & (POLLERR | POLLHUP | POLLNVAL)) {
                    break;
                }
                if (wrev & POLLIN) {
                    uint8_t drain[64];
                    while (read(wake_rfd, drain, sizeof(drain)) > 0) {}
                }
            }
            int fatal_main = 0;
            for (int i = 0; i < n; i++) {
                if (!refs[i]) continue;
                short rev = pfds[i].revents;
                int is_main = (refs[i] == reg_ref || refs[i] == browse_ref);
                if (rev & POLLIN) {
                    if (DNSServiceProcessResult(refs[i]) != kDNSServiceErr_NoError) {
                        if (is_main) {
                            fatal_main = 1;
                            break;
                        }
                        for (int k = g_task_cnt - 1; k >= 0; k--) {
                            if (g_tasks[k].ref == refs[i] && g_tasks[k].gen == ref_gens[i]) {
                                drop_task(k);
                                break;
                            }
                        }
                        continue;
                    }
                }
                if (rev & (POLLERR | POLLHUP | POLLNVAL)) {
                    if (is_main) {
                        fatal_main = 1;
                        break;
                    }
                    for (int k = g_task_cnt - 1; k >= 0; k--) {
                        if (g_tasks[k].ref == refs[i] && g_tasks[k].gen == ref_gens[i]) {
                            drop_task(k);
                            break;
                        }
                    }
                }
            }
            if (fatal_main) {
                break;
            }
        }
        if (g_task_cnt > 0) {
            uint64_t tnow = now_ms();
            for (int i = g_task_cnt - 1; i >= 0; i--) {
                if (tnow >= g_tasks[i].deadline_ms) {
                    drop_task(i);
                }
            }
        }
    }

    for (int i = g_task_cnt - 1; i >= 0; i--) {
        drop_task(i);
    }
    if (browse_ref) DNSServiceRefDeallocate(browse_ref);
    if (reg_ref) DNSServiceRefDeallocate(reg_ref);
    close_wake_pipe();
    atomic_store(&g_running, 0);
    return NULL;
}

int32_t xh_dnssd_start(
    const char *reg_instance,
    uint16_t reg_port,
    const uint8_t *txt,
    uint16_t txt_len,
    xh_dnssd_peer_fn on_peer
) {
    pthread_mutex_lock(&g_life_mu);
    if (g_thread_valid) {
        if (atomic_load(&g_running)) {
            pthread_mutex_unlock(&g_life_mu);
            return 0;
        }
        pthread_join(g_thread, NULL);
        g_thread_valid = 0;
    }
    int fds[2] = {-1, -1};
    if (pipe(fds) == 0) {
        for (int i = 0; i < 2; i++) {
            int fl = fcntl(fds[i], F_GETFL, 0);
            if (fl >= 0) fcntl(fds[i], F_SETFL, fl | O_NONBLOCK);
            int fdfl = fcntl(fds[i], F_GETFD, 0);
            if (fdfl >= 0) fcntl(fds[i], F_SETFD, fdfl | FD_CLOEXEC);
        }
    }
    pthread_mutex_lock(&g_cfg_mu);
    if (g_wake_fd[0] >= 0) close(g_wake_fd[0]);
    if (g_wake_fd[1] >= 0) close(g_wake_fd[1]);
    g_wake_fd[0] = fds[0];
    g_wake_fd[1] = fds[1];
    snprintf(g_reg_instance, sizeof(g_reg_instance), "%s", reg_instance ? reg_instance : "");
    g_reg_port = reg_port;
    g_txt_len = txt_len < sizeof(g_txt) ? txt_len : (uint16_t)sizeof(g_txt);
    if (txt && g_txt_len > 0) memcpy(g_txt, txt, g_txt_len);
    g_txt_dirty = 0;
    g_on_peer = on_peer;
    pthread_mutex_unlock(&g_cfg_mu);

    atomic_store(&g_stop, 0);
    atomic_store(&g_running, 1);
    if (pthread_create(&g_thread, NULL, dnssd_worker, NULL) != 0) {
        close_wake_pipe();
        atomic_store(&g_running, 0);
        pthread_mutex_unlock(&g_life_mu);
        return -1;
    }
    g_thread_valid = 1;
    pthread_mutex_unlock(&g_life_mu);
    return 0;
}

void xh_dnssd_update_txt(const uint8_t *txt, uint16_t txt_len) {
    pthread_mutex_lock(&g_cfg_mu);
    g_txt_len = txt_len < sizeof(g_txt) ? txt_len : (uint16_t)sizeof(g_txt);
    if (txt && g_txt_len > 0) memcpy(g_txt, txt, g_txt_len);
    g_txt_dirty = 1;
    pthread_mutex_unlock(&g_cfg_mu);
    wake_worker();
}

void xh_dnssd_stop(void) {
    pthread_mutex_lock(&g_life_mu);
    atomic_store(&g_stop, 1);
    wake_worker();
    if (g_thread_valid) {
        pthread_join(g_thread, NULL);
        g_thread_valid = 0;
    }
    pthread_mutex_unlock(&g_life_mu);
}
