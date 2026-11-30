#include <ifaddrs.h>
#include <stdio.h>
#include <net/if.h>

int main(void)
{
    struct ifaddrs *a = NULL, *p;
    if (getifaddrs(&a) != 0) {
        perror("getifaddrs");
        return 1;
    }
    for (p = a; p != NULL; p = p->ifa_next) {
        if (p->ifa_name != NULL) {
            puts(p->ifa_name);
        }
    }
    freeifaddrs(a);
    return 0;
}
