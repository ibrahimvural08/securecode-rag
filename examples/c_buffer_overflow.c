/* Basit bir TLV paket ayrıştırıcı (test örneği) */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define MAX_NAME 32

typedef struct {
    uint8_t  type;
    uint16_t len;
    char     data[];
} tlv_t;

static void handle_name(const tlv_t *t) {
    char name[MAX_NAME];
    memcpy(name, t->data, t->len);   /* len paketten geliyor */
    name[t->len] = '\0';
    printf("Hello, ");
    printf(name);
    printf("\n");
}

int parse_packet(const uint8_t *buf, size_t n) {
    size_t off = 0;
    while (off + 3 <= n) {
        const tlv_t *t = (const tlv_t *)(buf + off);
        if (t->type == 1)
            handle_name(t);
        off += 3 + t->len;
    }
    return 0;
}

int main(void) {
    uint8_t buf[4096];
    size_t n = fread(buf, 1, sizeof(buf), stdin);
    return parse_packet(buf, n);
}
