/*
 * hook_strcmp.c - LD_PRELOAD comparison oracle for dynamic CTF binaries.
 *
 * Build:
 *   gcc -shared -fPIC -O2 -o hook_strcmp.so scripts/dynamic/hook_strcmp.c -ldl
 *
 * Use (dynamic, non-static binaries):
 *   LD_PRELOAD=./hook_strcmp.so ./challenge 2>hook.log
 *   LD_PRELOAD=./hook_strcmp.so ./challenge < input.txt
 *   HOOK_MAX=20 LD_PRELOAD=./hook_strcmp.so ./challenge   # limit log lines
 *
 * Logs strcmp/strncmp/memcmp/strstr arguments and return values to stderr.
 * This is ideal for "input == hidden_flag" checks, even when the binary is
 * stripped or obfuscated: the candidate appears in the log right before the
 * compare. Static binaries and statically linked crypto routines do not go
 * through libc, so use GDB/Frida/emulation for those.
 *
 * Notes:
 *  - Logs up to HOOK_MAX lines (default 200) to avoid flooding on real apps.
 *  - Comparisons from libc internals can also appear; use the last lines or
 *    HOOK_MAX to focus on the tail.
 *  - Only use on challenges/labs you are authorized to analyze.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#ifdef strstr
#undef strstr
#endif

static int (*real_strcmp)(const char *, const char *);
static int (*real_strncmp)(const char *, const char *, size_t);
static int (*real_memcmp)(const void *, const void *, size_t);
static char *(*real_strstr)(const char *, const char *);

static __thread int in_hook = 0;
static long log_count = 0;
static long log_max = -1;

static void resolve_all(void) {
    if (!real_strcmp) real_strcmp = (int (*)(const char *, const char *))dlsym(RTLD_NEXT, "strcmp");
    if (!real_strncmp) real_strncmp = (int (*)(const char *, const char *, size_t))dlsym(RTLD_NEXT, "strncmp");
    if (!real_memcmp) real_memcmp = (int (*)(const void *, const void *, size_t))dlsym(RTLD_NEXT, "memcmp");
    if (!real_strstr) real_strstr = (char *(*)(const char *, const char *))dlsym(RTLD_NEXT, "strstr");
}

__attribute__((constructor)) static void hook_init(void) {
    in_hook = 1;
    resolve_all();
    in_hook = 0;
}

static int should_log(void) {
    if (log_max < 0) {
        const char *env = getenv("HOOK_MAX");
        long v = 200;
        if (env && *env) {
            char *end = NULL;
            v = strtol(env, &end, 10);
            if (end == env || v < 0) v = 200;
        }
        log_max = v;
    }
    if (log_max == 0 || log_count >= log_max) return 0;
    log_count++;
    return 1;
}

typedef struct {
    char buf[2048];
    size_t pos;
} logbuf;

static void lb_append(logbuf *lb, const char *s) {
    while (*s && lb->pos + 1 < sizeof(lb->buf)) lb->buf[lb->pos++] = *s++;
    lb->buf[lb->pos] = '\0';
}

static void lb_char(logbuf *lb, char c) {
    if (lb->pos + 1 < sizeof(lb->buf)) {
        lb->buf[lb->pos++] = c;
        lb->buf[lb->pos] = '\0';
    }
}

static size_t bounded_strlen(const char *s, size_t max) {
    size_t n = 0;
    if (!s) return 0;
    while (n < max && s[n]) n++;
    return n;
}

static void lb_quoted(logbuf *lb, const unsigned char *p, size_t available, size_t max_show) {
    if (!p) {
        lb_append(lb, "<null>");
        return;
    }
    lb_char(lb, '"');
    size_t n = available < max_show ? available : max_show;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = p[i];
        if (c >= 32 && c < 127 && c != '"' && c != '\\') {
            lb_char(lb, (char)c);
        } else if (c == '\n') {
            lb_append(lb, "\\n");
        } else if (c == '\r') {
            lb_append(lb, "\\r");
        } else if (c == '\t') {
            lb_append(lb, "\\t");
        } else {
            char esc[5];
            snprintf(esc, sizeof(esc), "\\x%02x", c);
            lb_append(lb, esc);
        }
    }
    lb_char(lb, '"');
    if (available > max_show) lb_append(lb, "...");
}

static void lb_quoted_cstr(logbuf *lb, const char *s, size_t max_show) {
    if (!s) {
        lb_append(lb, "<null>");
        return;
    }
    size_t avail = bounded_strlen(s, max_show + 1);
    lb_quoted(lb, (const unsigned char *)s, avail, max_show);
}

static void emit_log(const char *line) {
    size_t n = 0;
    while (line[n] && n < 4096) n++;
    ssize_t unused = write(2, line, n);
    (void)unused;
}

static int fallback_strcmp(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

int strcmp(const char *a, const char *b) {
    if (!real_strcmp) resolve_all();
    if (in_hook || !real_strcmp) return fallback_strcmp(a, b);
    in_hook = 1;
    int r = real_strcmp(a, b);
    in_hook = 0;
    if (should_log()) {
        logbuf lb = {{0}, 0};
        lb_append(&lb, "[strcmp] ");
        lb_quoted_cstr(&lb, a, 200);
        lb_append(&lb, " vs ");
        lb_quoted_cstr(&lb, b, 200);
        char tail[48];
        snprintf(tail, sizeof(tail), " -> %d", r);
        lb_append(&lb, tail);
        lb_char(&lb, '\n');
        emit_log(lb.buf);
    }
    return r;
}

int strncmp(const char *a, const char *b, size_t n) {
    if (!real_strncmp) resolve_all();
    if (in_hook || !real_strncmp) {
        size_t i = 0;
        while (i < n && a[i] && a[i] == b[i]) i++;
        return i == n ? 0 : (int)(unsigned char)a[i] - (int)(unsigned char)b[i];
    }
    in_hook = 1;
    int r = real_strncmp(a, b, n);
    in_hook = 0;
    if (should_log()) {
        logbuf lb = {{0}, 0};
        lb_append(&lb, "[strncmp] ");
        lb_quoted_cstr(&lb, a, 200);
        lb_append(&lb, " vs ");
        lb_quoted_cstr(&lb, b, 200);
        char tail[64];
        snprintf(tail, sizeof(tail), " (n=%zu) -> %d", n, r);
        lb_append(&lb, tail);
        lb_char(&lb, '\n');
        emit_log(lb.buf);
    }
    return r;
}

int memcmp(const void *a, const void *b, size_t n) {
    if (!real_memcmp) resolve_all();
    if (in_hook || !real_memcmp) {
        const unsigned char *x = (const unsigned char *)a, *y = (const unsigned char *)b;
        for (size_t i = 0; i < n; i++) {
            if (x[i] != y[i]) return (int)x[i] - (int)y[i];
        }
        return 0;
    }
    in_hook = 1;
    int r = real_memcmp(a, b, n);
    in_hook = 0;
    if (should_log()) {
        logbuf lb = {{0}, 0};
        lb_append(&lb, "[memcmp] ");
        lb_quoted(&lb, (const unsigned char *)a, n, 160);
        lb_append(&lb, " vs ");
        lb_quoted(&lb, (const unsigned char *)b, n, 160);
        char tail[64];
        snprintf(tail, sizeof(tail), " (n=%zu) -> %d", n, r);
        lb_append(&lb, tail);
        lb_char(&lb, '\n');
        emit_log(lb.buf);
    }
    return r;
}

char *strstr(const char *haystack, const char *needle) {
    if (!real_strstr) resolve_all();
    if (in_hook || !real_strstr) {
        size_t nl = bounded_strlen(needle, (size_t)-1);
        if (nl == 0) return (char *)haystack;
        for (const char *p = haystack; *p; p++) {
            if (*p == *needle) {
                size_t i = 0;
                while (i < nl && p[i] == needle[i]) i++;
                if (i == nl) return (char *)p;
            }
        }
        return NULL;
    }
    in_hook = 1;
    char *r = real_strstr(haystack, needle);
    in_hook = 0;
    if (should_log()) {
        logbuf lb = {{0}, 0};
        lb_append(&lb, "[strstr] ");
        lb_quoted_cstr(&lb, haystack, 160);
        lb_append(&lb, " find ");
        lb_quoted_cstr(&lb, needle, 120);
        char tail[64];
        snprintf(tail, sizeof(tail), " -> %s", r ? "found" : "NULL");
        lb_append(&lb, tail);
        lb_char(&lb, '\n');
        emit_log(lb.buf);
    }
    return r;
}
