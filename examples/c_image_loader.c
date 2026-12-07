/* Basit bir görüntü dosyası yükleyici (test örneği, ayar sırasında kullanılmayan dosya) */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

typedef struct {
    uint32_t width;
    uint32_t height;
    uint16_t comment_len;
} img_hdr_t;

uint8_t *load_image(const uint8_t *file, size_t size) {
    if (size < sizeof(img_hdr_t))
        return NULL;
    const img_hdr_t *h = (const img_hdr_t *)file;

    uint32_t pixels = h->width * h->height * 4;
    uint8_t *img = malloc(pixels);
    if (!img)
        return NULL;
    memcpy(img, file + sizeof(img_hdr_t), size - sizeof(img_hdr_t));

    char comment[64];
    const uint8_t *c = file + sizeof(img_hdr_t) + pixels;
    memcpy(comment, c, h->comment_len);
    comment[63] = '\0';
    printf("comment: %s\n", comment);
    return img;
}
