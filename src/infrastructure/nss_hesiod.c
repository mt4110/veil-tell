#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <nss.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define VEIL_TELL_NSS_PORT 25353
#define VEIL_TELL_NSS_MAX_WIRE 260

static int send_all(int fd, const uint8_t *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
}

static void report_nss_lookup(const char *name) {
    if (!name || !*name) {
        return;
    }
    int saved_errno = errno;
    size_t raw_len = strlen(name);
    size_t wire_len = raw_len > VEIL_TELL_NSS_MAX_WIRE ? VEIL_TELL_NSS_MAX_WIRE : raw_len;

    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        errno = saved_errno;
        return;
    }

    struct timeval tv;
    tv.tv_sec = 0;
    tv.tv_usec = 500000;
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(VEIL_TELL_NSS_PORT);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    while (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) < 0) {
        if (errno == EINTR) {
            continue;
        }
        close(fd);
        errno = saved_errno;
        return;
    }

    uint8_t packet[2 + VEIL_TELL_NSS_MAX_WIRE];
    packet[0] = (uint8_t)((wire_len >> 8) & 0xff);
    packet[1] = (uint8_t)(wire_len & 0xff);
    memcpy(packet + 2, name, wire_len);

    if (send_all(fd, packet, 2 + wire_len) == 0) {
        uint8_t ack = 0;
        for (;;) {
            ssize_t r = recv(fd, &ack, 1, 0);
            if (r < 0 && errno == EINTR) {
                continue;
            }
            break;
        }
    }

    close(fd);
    errno = saved_errno;
}

static enum nss_status deny_lookup(const char *name, int *errnop, int *h_errnop) {
    report_nss_lookup(name);
    if (errnop) {
        *errnop = ENOENT;
    }
    if (h_errnop) {
        *h_errnop = HOST_NOT_FOUND;
    }
    return NSS_STATUS_NOTFOUND;
}

enum nss_status _nss_hesiod_gethostbyname4_r(
    const char *name,
    struct gaih_addrtuple **pat,
    char *buffer,
    size_t buflen,
    int *errnop,
    int *h_errnop,
    int32_t *ttlp
) {
    (void)pat;
    (void)buffer;
    (void)buflen;
    (void)ttlp;
    return deny_lookup(name, errnop, h_errnop);
}

enum nss_status _nss_hesiod_gethostbyname3_r(
    const char *name,
    int af,
    struct hostent *result,
    char *buffer,
    size_t buflen,
    int *errnop,
    int *h_errnop,
    int32_t *ttlp,
    char **canonp
) {
    (void)af;
    (void)result;
    (void)buffer;
    (void)buflen;
    (void)ttlp;
    (void)canonp;
    return deny_lookup(name, errnop, h_errnop);
}

enum nss_status _nss_hesiod_gethostbyname2_r(
    const char *name,
    int af,
    struct hostent *result,
    char *buffer,
    size_t buflen,
    int *errnop,
    int *h_errnop
) {
    (void)af;
    (void)result;
    (void)buffer;
    (void)buflen;
    return deny_lookup(name, errnop, h_errnop);
}

enum nss_status _nss_hesiod_gethostbyname_r(
    const char *name,
    struct hostent *result,
    char *buffer,
    size_t buflen,
    int *errnop,
    int *h_errnop
) {
    (void)result;
    (void)buffer;
    (void)buflen;
    return deny_lookup(name, errnop, h_errnop);
}
