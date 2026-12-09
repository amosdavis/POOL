/*
 * test_wfp_ports.c -- the interception port list's parse, run.
 *
 * pool.sys reads HKLM\...\Services\POOLDriver\Parameters\Ports when it loads
 * and turns the REG_MULTI_SZ into the list its WFP filters match on. That read
 * cannot be tested by loading the driver here (it wants a signed kernel
 * image), so this compiles the SAME function the driver includes --
 * windows/driver/pool_wfp_ports.h -- and feeds it the byte layout
 * ZwQueryValueKey would return.
 *
 * It used to carry a copy of the loop instead. The copy had not drifted from
 * the driver and still proved nothing: the loop it copied hung on the very
 * first comma-bearing element, and because the harness only printed, a stall
 * read as "no output yet". Every case below is a case that copy got wrong or
 * could not answer, and the run asserts rather than prints -- the exit status
 * is the result, so `make -C tests/unit check` is a gate.
 *
 * Two contracts beyond "which ports come out", because both were broken once:
 *   - res.steps <= chars. Termination is measured, not argued about. The old
 *     loop consumed nothing on an element beginning with a non-digit and hung
 *     DriverEntry at PASSIVE_LEVEL, which stalled an auto-start service's boot.
 *   - nothing is written at or past res.count. A list the filter reads by
 *     count must not be sharing the array with a stale tail.
 */
#include <stdio.h>
#include <string.h>

#include "../../windows/pool_win_ipc.h"       /* POOL_INTERCEPT_MAX_PORTS */
#include "../../windows/driver/pool_wfp_ports.h"

#define MAX_ITEMS 20
#define IMG_CHARS 512

static int checks;
static int failures;

struct ports_case {
    const char *name;
    /* REG_MULTI_SZ elements, one NUL after each. */
    const char *items[MAX_ITEMS];
    int n_items;
    /* Leave the last element's terminating NUL out, so `chars` really is a
     * count and not the length of a NUL-terminated string. */
    int no_final_nul;
    const uint16_t *want;
    int want_n;
    uint32_t want_dropped;
    const char *why;
};

/* The image is uint16_t, not wchar_t, and that is the point rather than a
 * detail: a REG_MULTI_SZ is a sequence of 16-bit code units, which is exactly
 * what pool_wfp_ports_parse reads. On Windows the two types are the same width
 * and nothing changes; on Linux wchar_t is 4 bytes, so a wchar_t buffer read as
 * uint16_t neither type-checks nor holds the layout it claims -- each character
 * arrives as two 16-bit slots, the second always zero, which the parse reads as
 * a separator and so cuts every multi-digit run in half. Building the image in
 * uint16_t leaves one code path for both platforms to take. */
static uint32_t mk_image(uint16_t *dst, uint32_t cap, const struct ports_case *c)
{
    uint32_t at = 0;
    int i;
    int j;

    for (i = 0; i < c->n_items; i++) {
        const char *s = c->items[i];

        if (c->no_final_nul && i == c->n_items - 1) {
            for (j = 0; s[j] && at + 1 < cap; j++)
                dst[at++] = (uint16_t)(unsigned char)s[j];
            break;
        }
        for (j = 0; s[j] && at + 1 < cap; j++)
            dst[at++] = (uint16_t)(unsigned char)s[j];
        if (at + 1 < cap)
            dst[at++] = 0;
    }
    return at;
}

static void render_items(char *dst, size_t cap, const struct ports_case *c)
{
    size_t at = 0;
    int i;
    int j;

    if (cap > 0)
        dst[0] = '\0';
    for (i = 0; i < c->n_items; i++) {
        const char *s = c->items[i];

        if (i > 0 && at + 1 < cap)
            dst[at++] = '|';
        for (j = 0; s[j] && at + 2 < cap; j++)
            dst[at++] = s[j];
    }
    dst[at] = '\0';
}

static void render_ports(char *dst, size_t cap, const uint16_t *ports, int n)
{
    size_t at = 0;
    int i;

    if (n == 0) {
        if (cap > 4)
            strcpy(dst, "(none)");
        return;
    }
    for (i = 0; i < n; i++) {
        int w;

        if (i > 0 && at + 1 < cap)
            dst[at++] = ',';
        w = snprintf(dst + at, cap - at, "%u", (unsigned)ports[i]);
        if (w <= 0)
            break;
        at += (size_t)w;
        if (at + 1 >= cap)
            break;
    }
    dst[at] = '\0';
}

static void run_case(const struct ports_case *c)
{
    uint16_t img[IMG_CHARS];
    uint16_t ports[POOL_INTERCEPT_MAX_PORTS];
    char in_label[160];
    char got_label[160];
    char want_label[160];
    struct pool_wfp_ports_result res;
    uint32_t chars;
    uint32_t i;
    int ok = 1;
    const char *bad = NULL;

    chars = mk_image(img, IMG_CHARS, c);
    /* A pattern past the end, so a write at or beyond res.count is caught. */
    memset(ports, 0xAB, sizeof(ports));
    res = pool_wfp_ports_parse(img, chars, ports, POOL_INTERCEPT_MAX_PORTS);

    if (res.count != (uint32_t)c->want_n) {
        ok = 0;
        bad = "port count";
    }
    if (res.dropped != c->want_dropped) {
        ok = 0;
        bad = "dropped count";
    }
    for (i = 0; ok && i < res.count; i++) {
        if (ports[i] != c->want[i]) {
            ok = 0;
            bad = "port value";
        }
    }
    for (i = res.count; ok && i < POOL_INTERCEPT_MAX_PORTS; i++) {
        if (ports[i] != 0xABABu) {
            ok = 0;
            bad = "wrote past the count";
        }
    }
    if (res.steps > chars) {
        ok = 0;
        bad = "did not advance";
    }

    checks++;
    if (!ok)
        failures++;

    render_items(in_label, sizeof(in_label), c);
    render_ports(got_label, sizeof(got_label), ports, (int)res.count);
    render_ports(want_label, sizeof(want_label), c->want, c->want_n);

    printf("  %-4s %-28s %-24s -> %-18s",
           ok ? "ok" : "FAIL", c->name, in_label, got_label);
    if (res.dropped > 0)
        printf(" (+%u dropped)", (unsigned)res.dropped);
    printf("\n");
    if (!ok) {
        printf("       %s: wanted %d port(s) [%s] and %u dropped,"
               " got %u and %u (steps %u of %u chars)\n",
               bad, c->want_n, want_label, (unsigned)c->want_dropped,
               (unsigned)res.count, (unsigned)res.dropped,
               (unsigned)res.steps, (unsigned)chars);
        printf("       because: %s\n", c->why);
    }
}

int main(void)
{
    /* The shapes the tree's own writers produce: reg add /t REG_MULTI_SZ
     * /d "80,9253" makes ONE element holding a comma, and
     * Set-ItemProperty -Value '80, 9253' does the same. */
    static const uint16_t w_80_9253[] = { 80, 9253 };
    static const uint16_t w_9253[] = { 9253 };
    static const uint16_t w_443[] = { 443 };
    static const uint16_t w_80[] = { 80 };
    static const uint16_t w_3[] = { 3 };
    static const uint16_t w_1_65535[] = { 1, 65535 };
    static const uint16_t w_1_to_16[] = {
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16
    };
    static const struct ports_case cases[] = {
        { "two elements", { "80", "9253" }, 2, 0, w_80_9253, 2, 0,
          "the shape the MSI and install-driver.ps1 write" },
        { "comma in one element", { "80,9253" }, 1, 0, w_80_9253, 2, 0,
          "reg add /d \"80,9253\": one element, two ports" },
        { "word after a comma", { "9253, http" }, 1, 0, w_9253, 1, 0,
          "a comment in the value must not become a port" },
        { "trailing separator", { "80," }, 1, 0, w_80, 1, 0,
          "a trailing comma is a separator, not an element" },
        { "leading space", { " 443" }, 1, 0, w_443, 1, 0,
          "the stall the old loop hit: a non-digit first" },
        { "non-digit element", { "abc", "443" }, 2, 0, w_443, 1, 0,
          "one unusable element must not cost the next one" },
        { "every element non-digit", { "abc", "def" }, 2, 0, NULL, 0, 0,
          "no port at all: the caller keeps its default" },
        { "separators on both sides", { " 80 , http 9253 " }, 1, 0,
          w_80_9253, 2, 0, "whitespace and words are separators" },
        { "leading zeros", { "080" }, 1, 0, w_80, 1, 0,
          "\"080\" is 80 written out" },
        { "boundary 1 and 65535", { "1", "65535" }, 2, 0, w_1_65535, 2, 0,
          "both ends of the range are ports" },
        { "one past the top", { "65536" }, 1, 0, NULL, 0, 0,
          "65536 is not a port, so the default stands" },
        { "zero", { "0" }, 1, 0, NULL, 0, 0,
          "the ioctl rejects 0, so the registry must not accept it" },
        { "negative reads as its digits", { "-3" }, 1, 0, w_3, 1, 0,
          "'-' separates, so 3 is what is in the value" },
        { "ten-digit run", { "1234567890" }, 1, 0, NULL, 0, 0,
          "a long run must not wrap into range" },
        { "2^32 wraps to 65535", { "4295032831" }, 1, 0, NULL, 0, 0,
          "in uint32 this arrived as 65535, a port nobody wrote" },
        { "2^32+1 wraps to 1", { "4294967297" }, 1, 0, NULL, 0, 0,
          "in uint32 this arrived as port 1" },
        { "duplicate in one element", { "80,80" }, 1, 0, w_80, 1, 0,
          "the ioctl rejects a repeated port; the list must not hold one" },
        { "duplicate across elements", { "80", "80", "9253" }, 3, 0,
          w_80_9253, 2, 0, "the same, across elements" },
        { "empty element among ports", { "", "80" }, 2, 0, w_80, 1, 0,
          "an empty element is a separator, not a failure" },
        { "empty value", { "" }, 1, 0, NULL, 0, 0,
          "a zero-length REG_MULTI_SZ leaves the default in place" },
        { "no final NUL", { "80", "9253" }, 2, 1, w_80_9253, 2, 0,
          "the count is the count: the image may hold no terminator" },
        { "18 ports against a 16-slot array",
          { "1", "2", "3", "4", "5", "6", "7", "8", "9", "10",
            "11", "12", "13", "14", "15", "16", "17", "18" },
          18, 0, w_1_to_16, 16, 2,
          "the tail is counted, so the caller can journal that it was lost" },
    };
    size_t i;

    puts("pool_wfp_ports_parse -- the parse pool.sys runs at load");
    printf("  POOL_INTERCEPT_MAX_PORTS = %d\n\n", POOL_INTERCEPT_MAX_PORTS);

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
        run_case(&cases[i]);

    printf("\n%d case(s), %d failure(s)\n", checks, failures);
    return failures == 0 ? 0 : 1;
}