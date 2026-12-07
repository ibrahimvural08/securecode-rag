/* Sınır kontrollü TLV ayrıştırıcı (güvenli yazılmış) */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define MAX_VALUE 64

int parse_tlv(const uint8_t *buf, size_t n, uint8_t out[MAX_VALUE], size_t *out_len) {
    size_t off = 0;
    while (n - off >= 3) {
        uint8_t type = buf[off];
        uint16_t len = (uint16_t)((buf[off + 1] << 8) | buf[off + 2]);
        off += 3;
        if (len > n - off)
            return -1;
        if (type == 1) {
            if (len > MAX_VALUE)
                return -1;
            memcpy(out, buf + off, len);
            *out_len = len;
            return 0;
        }
        off += len;
    }
    return -1;
}
