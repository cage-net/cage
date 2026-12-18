#include <dns_sd.h>
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <time.h>

typedef void (*ProfileDiscoveryCallback)(void *, uint32_t, int, const char *);

struct Browse {
    ProfileDiscoveryCallback callback;
    void *context;
    DNSServiceErrorType error;
};

static void DNSSD_API discovered(
    DNSServiceRef service, DNSServiceFlags flags, uint32_t interface,
    DNSServiceErrorType error, const char *name, const char *type,
    const char *domain, void *context
) {
    (void)service;
    (void)type;
    (void)domain;
    struct Browse *browse = context;
    if (error != kDNSServiceErr_NoError) {
        browse->error = error;
    } else {
        browse->callback(browse->context, interface, (flags & kDNSServiceFlagsAdd) != 0, name);
    }
}

static uint64_t monotonicMilliseconds(void) {
    return clock_gettime_nsec_np(CLOCK_UPTIME_RAW) / 1000000;
}

int32_t browse_profile_shares(ProfileDiscoveryCallback callback, void *context) {
    struct Browse browse = {callback, context, kDNSServiceErr_NoError};
    DNSServiceRef service = NULL;
    DNSServiceErrorType error = DNSServiceBrowse(
        &service, 0, kDNSServiceInterfaceIndexAny, "_cage-share._tcp", "local.",
        discovered, &browse
    );
    if (error != kDNSServiceErr_NoError) {
        return error;
    }

    struct pollfd socket = { .fd = DNSServiceRefSockFD(service), .events = POLLIN };
    if (socket.fd < 0) {
        DNSServiceRefDeallocate(service);
        return kDNSServiceErr_Unknown;
    }
    const uint64_t deadline = monotonicMilliseconds() + 2000;
    for (uint64_t now = monotonicMilliseconds(); now < deadline; now = monotonicMilliseconds()) {
        int ready = poll(&socket, 1, (int)(deadline - now));
        if (ready < 0 && errno == EINTR) {
            continue;
        }
        if (ready == 0) {
            break;
        }
        if (ready < 0 || !(socket.revents & POLLIN)) {
            error = kDNSServiceErr_Unknown;
            break;
        }
        error = DNSServiceProcessResult(service);
        if (error != kDNSServiceErr_NoError || browse.error != kDNSServiceErr_NoError) {
            break;
        }
    }
    DNSServiceRefDeallocate(service);
    return error != kDNSServiceErr_NoError ? error : browse.error;
}
