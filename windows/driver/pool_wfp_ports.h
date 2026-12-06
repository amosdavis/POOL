#ifndef POOL_WFP_PORTS_H
#define POOL_WFP_PORTS_H

/*
 * The interception port list's parse. One implementation, two callers.
 *
 * pool_km_wfp.c reads HKLM\...\Services\POOLDriver\Parameters\Ports when the
 * driver loads and turns the REG_MULTI_SZ into g_wfp.ports.
 * tests/unit/test_wfp_ports.c runs the same function on a hosted toolchain,
 * because pool.sys cannot be loaded there (no signature) and the parse is the
 * part of that read worth testing.
 *
 * A header rather than a translation unit because neither caller may add one:
 * the driver's source list is build-driver.ps1's and windows/Makefile's, and
 * the test is one file by design. The test used to carry a byte-for-byte copy
 * of the loop instead. The copy had not drifted -- and still proved nothing,
 * because the loop it copied hung on "80,9253" and the harness only printed,
 * so a stall read as "no output yet". A test whose result has to be read by
 * eye is not a gate.
 *
 * Free of WDK types on purpose. The caller supplies the buffer and the
 * character count ZwQueryValueKey reported, which is all the information
 * there is. The buffer is a uint16_t array rather than a WCHAR array because
 * WCHAR's width is a property of the toolchain (16 bits in the kernel and on
 * MSVC, 32 bits in glibc) while a registry MULTI_SZ is 16 bits everywhere.
 */

#include <stddef.h>
#include <stdint.h>

/* What a port is. 0 is not one: the ioctl rejects it, and so does this. */
#define POOL_WFP_PORT_MIN 1u
#define POOL_WFP_PORT_MAX 65535u

/* What the parse produced. `dropped` exists so the caller can journal a list
 * that the array could not hold, instead of losing the tail in silence, and
 * `steps` so that termination is a measurement rather than an argument. */
struct pool_wfp_ports_result {
    uint32_t count;    /* ports written to out[], 0..cap */
    uint32_t dropped;  /* further in-range ports that did not fit in out[] */
    uint32_t steps;    /* iterations taken; never more than `chars` */
};

static inline int pool_wfp_port_is_digit(uint16_t c)
{
    return c >= (uint16_t)L'0' && c <= (uint16_t)L'9';
}

/*
 * Read decimal ports out of a REG_MULTI_SZ image.
 *
 * `buf` is the value's data and `chars` its length in characters exactly as
 * ZwQueryValueKey reports it, so the image may hold no terminator at all and
 * the last element's terminating NUL is inside `chars`. `out` receives up to
 * `cap` ports; `res.dropped` counts the in-range ports past that.
 *
 * Every run of decimal digits is one candidate port, and everything else -- a
 * comma, a space, the NUL that ends an element, a stray letter -- separates
 * runs. So `reg add /t REG_MULTI_SZ /d "80,9253"`, which puts a comma inside
 * one element, and `Set-ItemProperty -Value '80, 9253'` both read as two
 * ports, while "9253, http" reads as one. A candidate is kept only in
 * 1..65535. A stray letter splits a run rather than losing the element it is
 * in, so "9x" reads as 9: deliberately lenient, on the reasoning already in
 * the caller, that one typo must not disable interception on every port.
 *
 * Accumulation stops at POOL_WFP_PORT_MAX rather than wrapping. In uint32,
 * 4295032831 came back as 65535 and 4294967297 as 1 -- both installed, both
 * wrong, and neither visible in the value that had been written. uint64 alone
 * is not enough either: a 16 KiB value can hold 16k digits.
 *
 * Duplicates collapse to their first occurrence. IOCTL_POOL_INTERCEPT rejects
 * a repeated port outright, so a list that reaches the filter through the
 * registry must not be able to contain one.
 *
 * The scan consumes at least one character per iteration and stops after `chars`
 * iterations whatever happens, so it terminates on any input including one
 * with no digit in it. That bound is what the old loop lacked: an element
 * beginning with a non-digit broke its inner loop having consumed nothing and
 * its NUL skip did not advance either, which hung DriverEntry at
 * PASSIVE_LEVEL and stalled an auto-start service's boot. The unit test
 * asserts res.steps <= chars rather than trusting the shape of the loop.
 */
static inline struct pool_wfp_ports_result
pool_wfp_ports_parse(const uint16_t *buf, size_t chars,
                     uint16_t *out, size_t cap)
{
    struct pool_wfp_ports_result res;
    size_t at = 0;
    uint32_t n = 0;
    uint32_t i;
    uint64_t v;
    int seen;

    res.count = 0;
    res.dropped = 0;
    res.steps = 0;

    while (at < chars) {
        /* One character per iteration is the contract. Asserting it here
         * costs a compare and makes a regression a failed check instead of a
         * service that never finishes loading. */
        if (++res.steps > (uint32_t)chars)
            break;
        if (!pool_wfp_port_is_digit(buf[at])) {
            at++;             /* a separator of any kind, NULs included */
            continue;
        }

        v = 0;
        while (at < chars && pool_wfp_port_is_digit(buf[at])) {
            uint16_t d = buf[at];

            /* Stop growing once the value cannot come back into range. */
            if (v <= (uint64_t)POOL_WFP_PORT_MAX)
                v = v * 10u + (uint64_t)(d - (uint16_t)L'0');
            at++;
        }

        if (v < (uint64_t)POOL_WFP_PORT_MIN || v > (uint64_t)POOL_WFP_PORT_MAX)
            continue;

        seen = 0;
        for (i = 0; i < n; i++) {
            if (out[i] == (uint16_t)v) {
                seen = 1;
                break;
            }
        }
        if (seen)
            continue;

        if (n < cap)
            out[n++] = (uint16_t)v;
        else
            res.dropped++;
    }

    res.count = n;
    return res;
}

#endif /* POOL_WFP_PORTS_H */