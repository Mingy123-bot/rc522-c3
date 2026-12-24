/* Reassemble short ASCII command lines out of arbitrarily split writes. */
#pragma once
#include <stddef.h>

typedef struct
{
    char buf[80];
    size_t n;
} line_feed_t;

/* Feed `len` bytes; cb() gets each complete, newline-stripped, non-empty line.
 * Overlong lines keep their first 79 chars (commands are short). */
static inline void line_feed(line_feed_t *f, const char *data, size_t len, void (*cb)(const char *))
{
    for (size_t i = 0; i < len; i++) {
        char c = data[i];
        if (c == '\r') continue;
        if (c == '\n') {
            f->buf[f->n] = '\0';
            if (f->n) cb(f->buf);
            f->n = 0;
        }
        else if (c >= 32 && f->n < sizeof(f->buf) - 1) {
            f->buf[f->n++] = c;
        }
    }
}
