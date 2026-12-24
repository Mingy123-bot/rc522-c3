/* Host test for the BLE line reassembler: gcc -Wall -Wextra -o /tmp/t_line_feed test/test_line_feed.c */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "../main/line_feed.h"

static char got[8][80];
static int n;

static void on_line(const char *s)
{
    if (n < 8) snprintf(got[n], sizeof(got[0]), "%s", s);
    n++;
}

int main(void)
{
    line_feed_t f = { 0 };

    /* a 20-byte-chunked write must reassemble into whole commands */
    const char *cmd = "write 4 00112233445566778899aabbccddeeff\n";
    for (size_t i = 0; i < strlen(cmd); i += 20)
        line_feed(&f, cmd + i, strlen(cmd) - i < 20 ? strlen(cmd) - i : 20, on_line);
    assert(n == 1 && strcmp(got[0], "write 4 00112233445566778899aabbccddeeff") == 0);

    /* CRLF, back-to-back lines, empty lines ignored */
    n = 0;
    const char *two = "dump\r\n\r\nH\n";
    line_feed(&f, two, strlen(two), on_line);
    assert(n == 2 && strcmp(got[0], "dump") == 0 && strcmp(got[1], "H") == 0);

    /* a line split mid-token keeps nothing from the previous line */
    n = 0;
    line_feed(&f, "rea", 3, on_line);
    line_feed(&f, "d 1\nkey", 7, on_line);
    assert(n == 1 && strcmp(got[0], "read 1") == 0);
    const char *key = " FFFFFFFFFFFF\n";
    line_feed(&f, key, strlen(key), on_line);
    assert(n == 2 && strcmp(got[1], "key FFFFFFFFFFFF") == 0);

    /* overlong input truncates instead of overflowing */
    n = 0;
    char big[200];
    memset(big, 'x', sizeof(big));
    big[sizeof(big) - 1] = '\n';
    line_feed(&f, big, sizeof(big), on_line);
    assert(n == 1 && strlen(got[0]) == 79);
    assert(got[0][0] == 'x');

    /* binary noise (NUL, control chars) is dropped, not appended */
    n = 0;
    const char noise[9] = "re\0ad\x01 2\n";   /* fixed size: strlen stops at NUL */
    line_feed(&f, noise, sizeof(noise), on_line);
    assert(n == 1 && strcmp(got[0], "read 2") == 0);

    puts("line_feed OK");
    return 0;
}
