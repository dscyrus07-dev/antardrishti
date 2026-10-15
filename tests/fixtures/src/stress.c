#include <regex.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <math.h>
#include <ctype.h>
static int cmp(const void *a, const void *b) { return *(const int *)a - *(const int *)b; }
int main(int argc, char **argv) {
    regex_t re; regmatch_t m[2];
    int v[5] = {5, 1, 4, 2, argc};
    regcomp(&re, "([a-z]+)[0-9]*", REG_EXTENDED);
    int ok = regexec(&re, argc > 1 ? argv[1] : "abc123", 2, m, 0);
    qsort(v, 5, sizeof v[0], cmp);
    double d = strtod("3.25e2", NULL);
    int a = 0, b = 0; sscanf("12 34", "%d %d", &a, &b);
    struct tm t = {0}; t.tm_year = 120; t.tm_mday = 1; time_t tt = mktime(&t);
    char buf[64]; strftime(buf, sizeof buf, "%Y-%m-%d", gmtime(&tt));
    printf("%d %d %f %d %s %.3f %d\n", ok, v[0], d, a + b, buf, sqrt(d), toupper(buf[0]));
    regfree(&re);
    return 0;
}
