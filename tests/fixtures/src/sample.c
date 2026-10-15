/* Test fixture for Rexa. Built with: gcc -O1 -fno-inline -o sample32.exe sample.c */
#include <stdio.h>
#include <string.h>

static unsigned int crc_table[256];

const char *greeting = "Hello from the Rexa test fixture";
const char *config_url = "https://example.com/api/v1/config";

void build_crc_table(void) {
    unsigned int i, j, c;
    for (i = 0; i < 256; i++) {
        c = i;
        for (j = 0; j < 8; j++) {
            if (c & 1)
                c = 0xEDB88320u ^ (c >> 1);
            else
                c = c >> 1;
        }
        crc_table[i] = c;
    }
}

unsigned int crc32_compute(const unsigned char *buf, unsigned int len) {
    unsigned int crc = 0xFFFFFFFFu;
    unsigned int i;
    for (i = 0; i < len; i++)
        crc = crc_table[(crc ^ buf[i]) & 0xFF] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFFu;
}

int classify(int value) {
    if (value < 0)
        return -1;
    if (value == 0)
        return 0;
    if (value > 100)
        return 2;
    return 1;
}

int sum_to(int n) {
    int total = 0;
    int i;
    for (i = 1; i <= n; i++)
        total += i;
    return total;
}

int main(int argc, char **argv) {
    build_crc_table();
    unsigned int crc = crc32_compute((const unsigned char *)greeting, (unsigned int)strlen(greeting));
    printf("%s\n", greeting);
    printf("crc=%08x class=%d sum=%d\n", crc, classify(argc), sum_to(argc * 10));
    if (argc > 1)
        printf("config: %s\n", config_url);
    return 0;
}
