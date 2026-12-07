/* TLS benzeri heartbeat işleyici */
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define HB_REQUEST  1
#define HB_RESPONSE 2

typedef struct {
    uint8_t *data;      /* alınan kaydın tamamı */
    size_t   length;    /* alınan kaydın gerçek uzunluğu */
} record_t;

int send_record(const uint8_t *buf, size_t len);

int process_heartbeat(record_t *rec) {
    uint8_t *p = rec->data;
    uint8_t type = *p++;
    uint16_t payload = (uint16_t)((p[0] << 8) | p[1]);
    p += 2;

    if (type != HB_REQUEST)
        return 0;

    uint8_t *resp = malloc(3 + payload + 16);
    if (resp == NULL)
        return -1;
    resp[0] = HB_RESPONSE;
    resp[1] = payload >> 8;
    resp[2] = payload & 0xff;
    memcpy(resp + 3, p, payload);
    memset(resp + 3 + payload, 0, 16);

    int r = send_record(resp, 3 + payload + 16);
    free(resp);
    return r;
}
