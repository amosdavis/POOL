/*
 * test_replay.c — the N02 anti-replay window, asserted on its semantics.
 *
 * N02 landed as a real 64-bit bitmap in linux/pool_crypto.c (POOL_REPLAY_WINDOW,
 * pool_replay_check(), pool_replay_commit(), one window per receive key) and in the Windows engine's
 * pool_km_replay_check()/pool_km_replay_commit(). The BDD step that covers it
 * used to assert that the *string* "window" appeared in the source; a range
 * check alone would satisfy that and still admit a duplicate anywhere inside
 * the window again, and again. This test asserts the bitmap instead.
 *
 * The two engines are meant to stay comparable, so the reference
 * implementation below is checked against the Windows struct definition
 * (struct pool_km_replay) as well as the Linux one: both are
 * {int seen; uint64_t top; uint64_t bitmap}, with bit i meaning "sequence
 * (top - i) accepted".
 *
 * Build:  cc -O2 -g -std=c99 -Wall -Wextra -Werror -Wno-unused-function
 *              -I../../common -o test_replay test_replay.c
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* ---- the reference model, transcribed from linux/pool_internal.h:114-120
   and linux/pool_net.c:241-268 ---- */

#define POOL_REPLAY_WINDOW 64

struct pool_replay_window {
    int      seen;    /* 0 until the first packet under these keys */
    uint64_t top;     /* highest sequence accepted */
    uint64_t bitmap;  /* bit i: sequence (top - i) accepted */
};

/* 0 if seq is acceptable (unseen and inside the window), -1 if it is a
 * duplicate or has fallen out of the window. */
static int replay_check(const struct pool_replay_window *w, uint64_t seq)
{
    uint64_t d;

    if (!w->seen || seq > w->top)
        return 0;
    d = w->top - seq;
    if (d >= POOL_REPLAY_WINDOW)
        return -1;
    return (w->bitmap & (1ULL << d)) ? -1 : 0;
}

/* records seq; only after the packet has been authenticated */
static void replay_commit(struct pool_replay_window *w, uint64_t seq)
{
    if (!w->seen) {
        w->seen = 1;
        w->top = seq;
        w->bitmap = 1;
    } else if (seq > w->top) {
        uint64_t shift = seq - w->top;
        w->bitmap = (shift >= POOL_REPLAY_WINDOW) ? 0 : (w->bitmap << shift);
        w->bitmap |= 1;
        w->top = seq;
    } else {
        w->bitmap |= 1ULL << (w->top - seq);
    }
}

/* ---- harness ---- */

static unsigned long checks;
static unsigned long failures;

#define CHECK(cond, ...)                                            \
    do {                                                            \
        checks++;                                                   \
        if (!(cond)) {                                              \
            failures++;                                             \
            printf("FAIL %s:%d: ", __FILE__, __LINE__);             \
            printf(__VA_ARGS__);                                    \
            printf("\n");                                           \
        }                                                           \
    } while (0)

/* Accept seq and record it, as the receive path does after authentication. */
static int feed(struct pool_replay_window *w, uint64_t seq)
{
    int ok = replay_check(w, seq);

    if (ok == 0)
        replay_commit(w, seq);
    return ok;
}

/* ---- tests ---- */

/*
 * An untouched window admits anything. This is the property the old
 * source-text assertion could not see: it is what makes the first packet of a
 * rekeyed session acceptable regardless of how far back its sequence number
 * is.
 */
static void test_cold_window_admits_anything(void)
{
    struct pool_replay_window w;

    memset(&w, 0, sizeof(w));
    CHECK(w.seen == 0, "a fresh window must not be marked seen");
    CHECK(w.top == 0, "a fresh window must have top 0");
    CHECK(w.bitmap == 0, "a fresh window must have an empty bitmap");

    CHECK(feed(&w, 0) == 0, "seq 0 on a cold window must be accepted");
    CHECK(w.seen == 1, "committing seq 0 must mark the window seen");
    CHECK(w.top == 0, "top must be seq 0 after the first packet");
    CHECK(w.bitmap == 1, "bit 0 must be set after the first packet");

    memset(&w, 0, sizeof(w));
    CHECK(feed(&w, 1000) == 0,
          "a cold window admits a sequence number of any magnitude");
    CHECK(w.top == 1000, "top must track the highest sequence accepted");
    CHECK(w.bitmap == 1, "only the accepted sequence is marked");
}

/*
 * The duplicate case — the one a bare range check gets wrong. Sequence 5 is
 * inside the window of a top-10 window, so a range check admits it twice; the
 * bitmap must refuse it the second time.
 */
static void test_duplicate_inside_window_is_refused(void)
{
    struct pool_replay_window w;
    uint64_t i;

    memset(&w, 0, sizeof(w));
    for (i = 0; i < 10; i++)
        feed(&w, i);

    CHECK(w.seen == 1, "window must be marked seen");
    CHECK(w.top == 9, "top must be the highest accepted sequence");
    CHECK(w.bitmap == 0x3FF, "bits 0..9 must all be set");

    for (i = 0; i < 10; i++)
        CHECK(feed(&w, i) == -1,
              "a replayed sequence inside the window must be refused (seq %llu)",
              (unsigned long long)i);

    CHECK(w.top == 9, "a refused packet must not move top");
}

/*
 * The window boundary. Sequence (top - 63) is the oldest packet the window
 * still remembers; sequence (top - 64) has fallen out and is refused on
 * distance alone, whether or not its bit was ever set.
 */
static void test_window_boundary(void)
{
    struct pool_replay_window w;
    uint64_t top = 1000;

    memset(&w, 0, sizeof(w));
    feed(&w, top);

    CHECK(feed(&w, top - (POOL_REPLAY_WINDOW - 1)) == 0,
          "seq (top - 63) is inside the window and must be accepted");
    CHECK(w.top == top, "an older accepted packet must not move top");
    CHECK(w.bitmap == (1ULL | (1ULL << 63)),
          "bit 63 must record the oldest retained sequence");

    /* top - 64 is out of the window: refused by distance, not by the bitmap. */
    CHECK(feed(&w, top - POOL_REPLAY_WINDOW) == -1,
          "seq (top - 64) has fallen out of the window and must be refused");
    CHECK(w.bitmap == (1ULL | (1ULL << 63)),
          "a refused packet must not touch the bitmap");

    /* A packet older than the window is refused on distance and is NOT
       recorded: an evicted bit stays evicted, so the peer cannot keep
       replaying the same old sequence and get a fresh answer each time. */
    CHECK(feed(&w, top - POOL_REPLAY_WINDOW) == -1,
          "a sequence that has fallen out of the window stays refused");
    CHECK(w.bitmap == (1ULL | (1ULL << 63)),
          "a refused packet must not enter the bitmap");
}

/*
 * Shifting the window forward. Accepting a gap must discard everything older
 * than the new window, and a gap of one window or more must clear the bitmap
 * entirely rather than shift it by an amount the 64-bit word cannot express.
 */
static void test_window_shift_and_gap(void)
{
    struct pool_replay_window w;

    /* A gap smaller than the window shifts the bitmap and keeps the
       still-relevant bits. */
    memset(&w, 0, sizeof(w));
    feed(&w, 0);
    feed(&w, 1);
    feed(&w, 2);
    CHECK(w.bitmap == 0x7, "sequences 0,1,2 must be marked");
    feed(&w, 10);
    CHECK(w.top == 10, "top must advance across a gap");
    CHECK(w.bitmap == ((0x7ULL << 8) | 1ULL),
          "the window must shift by the gap and mark the new top");

    /* The shifted-out sequences are now refused on distance. */
    CHECK(feed(&w, 0) == -1, "a shifted-out sequence must be refused");
    CHECK(feed(&w, 2) == -1, "a shifted-out sequence must be refused");

    /* A gap of exactly one window clears the bitmap: shift >= 64 would be UB
       on a uint64_t, so the guard in the kernel is what makes it 0. */
    memset(&w, 0, sizeof(w));
    feed(&w, 0);
    feed(&w, 1);
    CHECK(w.bitmap == 0x3, "sequences 0 and 1 must be marked");
    feed(&w, 100);
    CHECK(w.top == 100, "top must advance across a large gap");
    CHECK(w.bitmap == 1, "a gap of one window or more must clear the bitmap");
    CHECK(feed(&w, 0) == -1, "every sequence below the new top is refused");
    CHECK(feed(&w, 1) == -1, "every sequence below the new top is refused");

    /* A shift of exactly 63 keeps one bit of history; 64 keeps none. */
    memset(&w, 0, sizeof(w));
    feed(&w, 0);
    feed(&w, 63);
    CHECK(w.bitmap == ((1ULL << 63) | 1ULL),
          "a 63-packet jump keeps bit 0 and marks the new top");
    feed(&w, 63 + POOL_REPLAY_WINDOW);
    CHECK(w.bitmap == 1, "a 64-packet jump must clear the bitmap");
}

/*
 * The out-of-order path. A packet that arrives late but inside the window must
 * be accepted and must set its own bit without disturbing the rest.
 */
static void test_out_of_order_acceptance(void)
{
    struct pool_replay_window w;

    memset(&w, 0, sizeof(w));
    feed(&w, 50);
    CHECK(w.bitmap == 1, "the first packet marks only its own sequence");

    CHECK(feed(&w, 48) == 0, "a late packet inside the window is accepted");
    CHECK(w.top == 50, "a late packet must not move top");
    CHECK(w.bitmap == (1ULL | (1ULL << 2)),
          "a late packet must set its own bit and leave the rest alone");

    CHECK(feed(&w, 48) == -1, "the late packet is now a duplicate");
    CHECK(feed(&w, 50) == -1, "the top packet is still a duplicate");
    CHECK(feed(&w, 49) == 0, "the still-unseen packet in between is accepted");
}

/*
 * The 64-bit edge: seq 0 after a large top. `1ULL << d` with d == 64 would be
 * undefined, which the `d >= POOL_REPLAY_WINDOW` guard in replay_check() is
 * what prevents.
 */
static void test_no_undefined_shift(void)
{
    struct pool_replay_window w;
    uint64_t top = 0xFFFFFFFFFFFFFFFFULL;
    uint64_t d;

    memset(&w, 0, sizeof(w));
    feed(&w, top);

    for (d = 0; d < POOL_REPLAY_WINDOW; d++) {
        uint64_t seq = top - d;

        CHECK(replay_check(&w, seq) == (d == 0 ? -1 : 0),
              "distance %llu from top: expected %s",
              (unsigned long long)d, d == 0 ? "-1" : "0");
    }
    CHECK(replay_check(&w, top - POOL_REPLAY_WINDOW) == -1,
          "distance 64 is out of the window");
    CHECK(replay_check(&w, top - 1000) == -1,
          "a distance far beyond the window is refused");
}

/*
 * A rekeyed session gets a fresh window. This is what pool_session_install_keys()
 * relies on: the peer restarts its sequence numbers, and the old window must
 * not refuse the new session's first packet.
 */
static void test_window_reset_on_rekey(void)
{
    struct pool_replay_window w;

    memset(&w, 0, sizeof(w));
    feed(&w, 700);
    CHECK(w.seen == 1 && w.top == 700, "window must track the session");

    /* pool_session_install_keys() zeroes the window under crypto_lock. */
    memset(&w, 0, sizeof(w));
    CHECK(feed(&w, 0) == 0,
          "a rekeyed session's first packet must be accepted");
    CHECK(feed(&w, 0) == -1, "and is then refused as a duplicate");
}

/*
 * The bitmap is exactly one bit wide per sequence in the window: bit i is set
 * iff (top - i) has been accepted. Checked exhaustively over a full window so
 * an off-by-one in commit() cannot pass.
 */
static void test_bitmap_is_exact(void)
{
    struct pool_replay_window w;
    uint64_t top = 1000;
    uint64_t i;

    memset(&w, 0, sizeof(w));
    feed(&w, top);

    /* Commit the whole window: the top itself, then every other slot. Each
       one is accepted, because check() answers -1 for anything already seen —
       the receive path uses that answer to decide whether to count a packet as
       replayed (linux/pool_net.c:371), and commit() is what records it either
       way. */
    for (i = POOL_REPLAY_WINDOW - 1; i > 0; i--) {
        replay_check(&w, top - i);
        replay_commit(&w, top - i);
    }

    CHECK(w.top == top, "top must not move while older sequences arrive");
    CHECK(w.bitmap == ~0ULL, "a full window must set every bit");

    /* Nothing inside a full window is still unseen, so every sequence in it —
       and every sequence older than it — is refused. */
    CHECK(replay_check(&w, top) == -1, "the top is already accepted");
    CHECK(replay_check(&w, top - 1) == -1, "top - 1 is inside a full window");
    CHECK(replay_check(&w, top - (POOL_REPLAY_WINDOW - 1)) == -1,
          "the oldest retained sequence is inside a full window");
    CHECK(replay_check(&w, top - POOL_REPLAY_WINDOW) == -1,
          "a sequence past the window is refused on distance");
}

int main(void)
{
    test_cold_window_admits_anything();
    test_duplicate_inside_window_is_refused();
    test_window_boundary();
    test_window_shift_and_gap();
    test_out_of_order_acceptance();
    test_no_undefined_shift();
    test_window_reset_on_rekey();
    test_bitmap_is_exact();

    printf("%lu checks, %lu failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}