/* Second fixture: structs, switch tables, nested loops, hashing.
 * Built for several targets with zig cc (see tests/fixtures/build_fixtures.py). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _MSC_VER
#define NOINLINE __declspec(noinline)
#else
#define NOINLINE __attribute__((noinline))
#endif

struct item {
    int id;
    int weight;
    const char *label;
    struct item *next;
};

static struct item pool[8];
static int pool_used;

NOINLINE struct item *item_new(int id, int weight, const char *label) {
    if (pool_used >= 8)
        return NULL;
    struct item *it = &pool[pool_used++];
    it->id = id;
    it->weight = weight;
    it->label = label;
    it->next = NULL;
    return it;
}

NOINLINE int list_total(const struct item *head) {
    int total = 0;
    while (head) {
        total += head->weight;
        head = head->next;
    }
    return total;
}

NOINLINE const char *day_name(int d) {
    switch (d) {
    case 0: return "sunday";
    case 1: return "monday";
    case 2: return "tuesday";
    case 3: return "wednesday";
    case 4: return "thursday";
    case 5: return "friday";
    case 6: return "saturday";
    default: return "unknown";
    }
}

NOINLINE unsigned int fnv1a(const char *s) {
    unsigned int h = 2166136261u;
    while (*s) {
        h ^= (unsigned char)*s++;
        h *= 16777619u;
    }
    return h;
}

NOINLINE void bubble_sort(int *a, int n) {
    for (int i = 0; i < n; i++)
        for (int j = 0; j + 1 < n - i; j++)
            if (a[j] > a[j + 1]) {
                int t = a[j];
                a[j] = a[j + 1];
                a[j + 1] = t;
            }
}

NOINLINE int clamp(int v, int lo, int hi) {
    if (v < lo)
        return lo;
    if (v > hi)
        return hi;
    return v;
}

NOINLINE int count_vowels(const char *s) {
    int n = 0;
    for (; *s; s++) {
        char c = *s | 0x20;
        if (c == 'a' || c == 'e' || c == 'i' || c == 'o' || c == 'u')
            n++;
    }
    return n;
}

NOINLINE int op_apply(int op, int a, int b) {
    switch (op) {
    case 0: return a + b;
    case 1: return a - b;
    case 2: return a * b;
    case 3: return b ? a / b : 0;
    case 4: return a & b;
    case 5: return a | b;
    case 6: return a ^ b;
    case 8: return a << (b & 31);
    case 9: return a >> (b & 31);
    default: return -1;
    }
}

int main(int argc, char **argv) {
    struct item *a = item_new(1, 10, "alpha");
    struct item *b = item_new(2, 32, "beta");
    if (a && b)
        a->next = b;
    int values[6] = {5, 3, 9, 1, argc, 7};
    bubble_sort(values, 6);
    const char *word = argc > 1 ? argv[1] : "reverse engineering";
    printf("total=%d day=%s hash=%08x vowels=%d clamp=%d first=%d\n", list_total(a), day_name(argc % 9),
           fnv1a(word), count_vowels(word), clamp(argc * 40, 0, 100), values[0]);
    return op_apply(argc, values[1], values[2]) & 1;
}
