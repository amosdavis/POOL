/*
 * pool_sysinfo.c - POOL procfs interface
 *
 * Creates /proc/pool/ with:
 *   - status: module status and identity
 *   - sessions: active session list with stats
 *   - telemetry: per-session telemetry data
 *   - journal: change audit log
 */

#include <linux/proc_fs.h>
#include <linux/seq_file.h>

#include "pool_internal.h"

/* ---- DTO snapshot getters (Clean Architecture boundary) ----
 *
 * Fill a value-copy of Entity state under the appropriate lock. The procfs
 * show functions below consume these DTOs and never index into struct pool,
 * struct pool_session, or pool.journal[] directly. */

int pool_status_snapshot(struct pool_status_dto *out)
{
    int i, active = 0;

    memset(out, 0, sizeof(*out));
    out->version = POOL_VERSION;
    out->listening = pool.listening;
    out->listen_port = pool.listen_port;
    out->max_sessions = POOL_MAX_SESSIONS;
    /* MISC-04: journal_count is written under journal_lock; atomic_read
     * gives the procfs adapter a defined value without taking that lock. */
    out->journal_count = atomic_read(&pool.journal_count);
    out->node_pubkey8 = pool.node_pubkey;
    pool_ident_status(&out->ident_loaded, &out->ident_sn,
                      out->node_addr, out->aid);
    out->kem_ready = pool.kem_present;
    {
        struct pool_listener ls[POOL_MAX_LISTENERS];
        int n = pool_net_listeners_copy(ls, POOL_MAX_LISTENERS);

        for (i = 0; i < n; i++) {
            out->listeners[i].port = ls[i].port;
            out->listeners[i].flags = ls[i].flags;
            out->listeners[i].admin = !ls[i].owner;
            out->listeners[i].uid = from_kuid_munged(&init_user_ns,
                                                     ls[i].uid);
        }
        out->nlisteners = n;
    }

    /* Active-session count is read under sessions_lock for consistency. */
    mutex_lock(&pool.sessions_lock);
    for (i = 0; i < POOL_MAX_SESSIONS; i++)
        if (pool.sessions[i].active)
            active++;
    mutex_unlock(&pool.sessions_lock);
    out->active_sessions = active;
    return 0;
}

int pool_session_snapshot(int idx, struct pool_session_dto *out)
{
    struct pool_session *s;

    if (idx < 0 || idx >= POOL_MAX_SESSIONS)
        return -EINVAL;
    memset(out, 0, sizeof(*out));

    mutex_lock(&pool.sessions_lock);
    s = &pool.sessions[idx];
    out->idx = idx;
    out->active = s->active;
    if (!s->active) {
        mutex_unlock(&pool.sessions_lock);
        return 0;
    }
    out->state = s->state;
    out->peer_addr = s->peer_addr;
    out->peer_port = s->peer_port;
    out->bytes_sent = s->bytes_sent;
    out->bytes_recv = s->bytes_recv;
    out->packets_sent = s->packets_sent;
    out->packets_since_rekey = s->crypto.packets_since_rekey;
    out->rekey_count = s->telemetry.rekey_count;
    out->transport = s->transport;
    out->retransmits = READ_ONCE(s->arq.retransmits);
    out->dropped_auth = READ_ONCE(s->arq.dropped_auth);
    out->service_port = s->service_port;
    if (s->takeover)
        out->owner_kind = 't';
    else if (s->acceptable)
        out->owner_kind = 'w';
    else if (s->owner)
        out->owner_kind = s->owner_persist ? 'a' : 'u';
    else if (s->owner_persist)
        out->owner_kind = 'o';
    else
        out->owner_kind = '-';
    out->owner_uid = from_kuid_munged(&init_user_ns, s->owner_uid);
    out->rtt_ns = s->telemetry.rtt_ns;
    out->jitter_ns = s->telemetry.jitter_ns;
    out->loss_rate_ppm = s->telemetry.loss_rate_ppm;
    out->throughput_bps = s->telemetry.throughput_bps;
    out->mtu_current = s->telemetry.mtu_current;
    out->uptime_ns = s->telemetry.uptime_ns;
    mutex_unlock(&pool.sessions_lock);
    return 0;
}

int pool_journal_snapshot(int idx, struct pool_journal_dto *out)
{
    if (idx < 0)
        return -EINVAL;
    memset(out, 0, sizeof(*out));

    mutex_lock(&pool.journal_lock);
    if (idx >= atomic_read(&pool.journal_count)) {
        mutex_unlock(&pool.journal_lock);
        return -ENOENT;
    }
    out->idx = idx;
    out->timestamp = pool.journal[idx].timestamp;
    out->change_type = pool.journal[idx].change_type;
    out->config_ver_before = pool.journal[idx].config_ver_before;
    out->config_ver_after = pool.journal[idx].config_ver_after;
    /* Hash and detail under the same lock hold as the scalar fields, so a
     * snapshot never pairs one entry's fields with another's. */
    memcpy(out->change_hash, pool.journal[idx].change_hash, 32);
    out->detail_length = pool.journal[idx].detail_length;
    if (out->detail_length > POOL_JOURNAL_DETAIL_MAX)
        out->detail_length = POOL_JOURNAL_DETAIL_MAX;
    memcpy(out->detail, pool.journal[idx].detail, out->detail_length);
    mutex_unlock(&pool.journal_lock);
    return 0;
}

/* ---- /proc/pool/status ---- */

/*
 * None of the seven ops tables below carries an .owner, and none can:
 * struct proc_ops (linux/proc_fs.h) is proc_flags plus a set of proc_*
 * function pointers -- eleven in 6.x and 7.0, ten in 5.9 -- and no module
 * field in any version. It is absent in 5.6, where the struct was introduced,
 * as well as 5.9, 6.12 and 7.0. Two earlier runs answered "error: 'const
 * struct proc_ops' has no member named 'proc_owner'" and then "'owner'" -- the
 * second one only stopped the module building, which made every module-backed
 * scenario fail on a missing pool.ko rather than on behaviour. The kernel's own
 * single_open_proc macro (include/linux/seq_file.h) emits exactly the shape
 * these seven tables have -- no owner in either.
 *
 * The refcount is not a per-ops field at all. fs/proc/inode.c synchronises on
 * the entry: proc_reg_open() calls use_pde(pde), which is
 * atomic_inc_unless_negative(&pde->in_use), and unuse_pde() completes
 * pde->pde_unload_completion when a removal is waiting. Note what that buys
 * and what it does not. Nothing on the proc path calls try_module_get, so an
 * open file under /proc/pool/ does not pin the module -- the kernel says so outright in
 * proc_reg_open's comment ("rmmod isn't blocked by opening file in /proc and
 * sitting on the descriptor"). What it buys is that proc_remove() waits for
 * in-flight readers and then force-calls ->proc_release on the rest, and after
 * rundown in_use stays negative so the fd answers -ENOENT rather than walking
 * freed text. Both halves matter here: the ->proc_release rundown calls is
 * single_release, which is vmlinux text, not pool's, so even that path never
 * touches a module symbol.
 *
 * This is why the module's other refcount holders need a field where the proc
 * path needs none: pool_fops in pool_main.c:607 and the tcp_ulp_ops table in
 * pool_takeover.c:1196 are struct file_operations and tcp_ulp_ops, both of
 * which do declare .owner. Conflating the two is what put `.owner` here.
 *
 * Unload needs no help either. pool_exit() calls pool_sysinfo_cleanup()
 * (pool_main.c:777), which proc_remove()s all seven entries, and proc_remove()
 * drains in-flight readers before returning, so no callback runs on text that
 * has been freed.
 */

static int pool_proc_status_show(struct seq_file *m, void *v)
{
    struct pool_status_dto st;
    int i;

    pool_status_snapshot(&st);

    seq_printf(m, "POOL Protocol v%d\n", st.version);
    /* Always "ready" in a running module: a failed KeyGen stops the load */
    seq_printf(m, "PQC (ML-KEM-768): %s\n",
               st.kem_ready ? "ready (every handshake)" : "absent (handshakes refused)");
    seq_printf(m, "Status: %s\n", st.listening ? "listening" : "idle");
    /* the node's announced port (pool_discover.c), then every service */
    seq_printf(m, "Listen port: %d\n", st.listen_port);
    seq_printf(m, "Listeners:");
    for (i = 0; i < st.nlisteners; i++) {
        seq_printf(m, " %u(%s%s,", st.listeners[i].port,
                   (st.listeners[i].flags & POOL_LISTEN_ALLOWLIST) ?
                   "allowlist " : "",
                   (st.listeners[i].flags & POOL_LISTEN_EPHEMERAL) ?
                   "nodes+ephemeral" : "nodes");
        if (st.listeners[i].admin)
            seq_printf(m, "node)");
        else
            seq_printf(m, "uid %u)", st.listeners[i].uid);
    }
    seq_printf(m, "%s\n", st.nlisteners ? "" : " none");
    seq_printf(m, "Active sessions: %d / %d\n", st.active_sessions, st.max_sessions);
    seq_printf(m, "Node pubkey: ");
    for (i = 0; i < 8; i++)
        seq_printf(m, "%02x", st.node_pubkey8[i]);
    seq_printf(m, "...\n");
    if (st.ident_loaded) {
        seq_printf(m, "Node address: ");
        for (i = 0; i < POOL_ADDR_SIZE; i++)
            seq_printf(m, "%02x", st.node_addr[i]);
        seq_printf(m, "\nIdentity AID: ");
        for (i = 0; i < 32; i++)
            seq_printf(m, "%02x", st.aid[i]);
        seq_printf(m, "\nIdentity key event: %llu\n", st.ident_sn);
    } else {
        seq_printf(m, "Node address: none (no identity loaded)\n");
    }
    seq_printf(m, "Journal entries: %d\n", st.journal_count);
    return 0;
}

static int pool_proc_status_open(struct inode *inode, struct file *file)
{
    return single_open(file, pool_proc_status_show, NULL);
}

static const struct proc_ops pool_proc_status_ops = {
    .proc_open = pool_proc_status_open,
    .proc_read = seq_read,
    .proc_lseek = seq_lseek,
    .proc_release = single_release,
};

/* ---- /proc/pool/sessions ---- */

static int pool_proc_sessions_show(struct seq_file *m, void *v)
{
    int i;
    struct pool_session_dto s;
    char owner[16];
    static const char *state_names[] = {
        "IDLE", "INIT_SENT", "CHALLENGED", "ESTABLISHED", "REKEYING", "CLOSING"
    };

    seq_printf(m, "%-4s %-16s %-6s %-12s %-12s %-12s %-12s %-8s %-6s %-6s %-10s\n",
               "IDX", "PEER", "PORT", "STATE", "SENT", "RECV",
               "PKTS_SENT", "REKEYS", "VIA", "SVC", "OWNER");

    for (i = 0; i < POOL_MAX_SESSIONS; i++) {
        if (pool_session_snapshot(i, &s) != 0 || !s.active)
            continue;

        /* REKEYS is rekeys completed; it showed packets since the last
         * one, a count that rose with every packet */
        if (s.owner_kind == 'u')
            snprintf(owner, sizeof(owner), "uid=%u", s.owner_uid);
        else
            strscpy(owner, s.owner_kind == 'a' ? "admin" :
                           s.owner_kind == 'o' ? "node" :
                           s.owner_kind == 'w' ? "accept" :
                           s.owner_kind == 't' ? "socket" : "-",
                    sizeof(owner));
        seq_printf(m, "%-4d %pI6c     %-6d %-12s %-12llu %-12llu %-12llu %-8u %-6s %-6u %-10s\n",
                   s.idx, s.peer_addr, s.peer_port,
                   (s.state < 6) ? state_names[s.state] : "UNKNOWN",
                   s.bytes_sent, s.bytes_recv,
                   s.packets_sent,
                   s.rekey_count,
                   s.transport == POOL_TRANSPORT_RAW ? "ip253" : "tcp",
                   s.service_port, owner);
    }
    return 0;
}

static int pool_proc_sessions_open(struct inode *inode, struct file *file)
{
    return single_open(file, pool_proc_sessions_show, NULL);
}

static const struct proc_ops pool_proc_sessions_ops = {
    .proc_open = pool_proc_sessions_open,
    .proc_read = seq_read,
    .proc_lseek = seq_lseek,
    .proc_release = single_release,
};

/* ---- /proc/pool/telemetry ---- */

static int pool_proc_telemetry_show(struct seq_file *m, void *v)
{
    int i;
    struct pool_session_dto s;

    seq_printf(m, "%-4s %-12s %-12s %-12s %-12s %-6s %-12s %-6s %-10s %-10s\n",
               "IDX", "RTT(us)", "JITTER(us)", "LOSS(ppm)",
               "THRU(Mbps)", "MTU", "UPTIME(s)", "VIA", "RETX", "BAD-AUTH");

    for (i = 0; i < POOL_MAX_SESSIONS; i++) {
        if (pool_session_snapshot(i, &s) != 0 || !s.active)
            continue;
        if (s.state != POOL_STATE_ESTABLISHED &&
            s.state != POOL_STATE_REKEYING)
            continue;

        seq_printf(m, "%-4d %-12llu %-12llu %-12u %-12u %-6u %-12llu %-6s %-10llu %-10llu\n",
                   s.idx,
                   s.rtt_ns / 1000,
                   s.jitter_ns / 1000,
                   s.loss_rate_ppm,
                   s.throughput_bps / 1000000,
                   s.mtu_current,
                   s.uptime_ns / 1000000000ULL,
                   s.transport == POOL_TRANSPORT_RAW ? "ip253" : "tcp",
                   (unsigned long long)s.retransmits,
                   (unsigned long long)s.dropped_auth);
    }
    return 0;
}

static int pool_proc_telemetry_open(struct inode *inode, struct file *file)
{
    return single_open(file, pool_proc_telemetry_show, NULL);
}

static const struct proc_ops pool_proc_telemetry_ops = {
    .proc_open = pool_proc_telemetry_open,
    .proc_read = seq_read,
    .proc_lseek = seq_lseek,
    .proc_release = single_release,
};

/* ---- /proc/pool/journal ---- */

static int pool_proc_journal_show(struct seq_file *m, void *v)
{
    int i, j;
    struct pool_status_dto st;
    struct pool_journal_dto e;
    uint8_t head[32];
    int degraded, bad_idx, verify_rc;
    static const char *change_names[] = {
        "NONE", "CONNECT", "DISCONNECT", "CONFIG", "REKEY", "ERROR", "DATA"
    };

    /* T7: chain head first, so operators can record the commitment
     * externally (e.g. into a transparency log) with a single read.
     * MISC-01: a chain that stopped being hashed publishes its sentinel
     * with the word DEGRADED, never a bare all-zero commitment that reads
     * as "the chains agree". */
    pool_journal_head(head);
    degraded = pool_journal_degraded();
    seq_printf(m, "Chain head: ");
    for (i = 0; i < 32; i++)
        seq_printf(m, "%02x", head[i]);
    seq_printf(m, "%s\n", degraded ? "  [DEGRADED: not hashed]" : "");

    /* Self-check (Tenet T5): recompute the chain from the stored rows.
     * Self-verification inside the modifiable domain proves nothing by
     * itself, but a mismatch localises accidental corruption; the
     * external check recomputes from the HASH/DETAIL columns below. */
    verify_rc = pool_journal_verify(&bad_idx);
    if (verify_rc == 0)
        seq_printf(m, "Verify: OK\n");
    else if (verify_rc == -EPROTO)
        seq_printf(m, "Verify: MISMATCH at %d\n", bad_idx);
    else
        seq_printf(m, "Verify: UNAVAILABLE\n");

    seq_printf(m, "%-4s %-20s %-12s %-6s %-6s %-64s %-19s\n",
               "IDX", "TIMESTAMP", "TYPE", "V_BEF", "V_AFT", "HASH", "DETAIL");

    pool_status_snapshot(&st);
    for (i = 0; i < st.journal_count; i++) {
        const char *tname;
        int printable;
        if (pool_journal_snapshot(i, &e) != 0)
            break;
        tname = (e.change_type < 7) ? change_names[e.change_type] : "UNKNOWN";

        /* Printable detail reads as text; anything else as hex, so a
         * binary detail cannot inject control bytes into the page. */
        printable = (e.detail_length > 0);
        for (j = 0; j < e.detail_length && printable; j++) {
            if (e.detail[j] < 0x20 || e.detail[j] > 0x7e)
                printable = 0;
        }
        seq_printf(m, "%-4d %-20llu %-12s %-6u %-6u ", e.idx, e.timestamp,
                   tname, e.config_ver_before, e.config_ver_after);
        for (j = 0; j < 32; j++)
            seq_printf(m, "%02x", e.change_hash[j]);
        seq_printf(m, " ");
        if (e.detail_length == 0) {
            seq_printf(m, "-");
        } else if (printable) {
            seq_printf(m, "%.*s", (int)e.detail_length, e.detail);
        } else {
            for (j = 0; j < e.detail_length; j++)
                seq_printf(m, "%02x", e.detail[j]);
        }
        seq_printf(m, "\n");
    }
    return 0;
}

static int pool_proc_journal_open(struct inode *inode, struct file *file)
{
    return single_open(file, pool_proc_journal_show, NULL);
}

static const struct proc_ops pool_proc_journal_ops = {
    .proc_open = pool_proc_journal_open,
    .proc_read = seq_read,
    .proc_lseek = seq_lseek,
    .proc_release = single_release,
};

/* ---- /proc/pool/integrity (T8: Integrity alert mechanism) ---- */

/* linux/Kbuild:60 passes -DPOOL_STACK_CANARY_LEVEL. A build that does not go
 * through Kbuild (a syntax check, an out-of-tree harness) has no such define,
 * and a bare #ifdef there would silently report level 0 — the same
 * "nothing said so" gap this line exists to close. */
#ifndef POOL_STACK_CANARY_LEVEL
#define POOL_STACK_CANARY_LEVEL 0
#endif

/* Which -fstack-protector form level n corresponds to, for the procfs line.
 * Kept out of seq_printf so the string table has one home and cannot drift
 * from the Kbuild comment that documents the same three levels. */
static const char *pool_canary_level_suffix(void)
{
    switch (POOL_STACK_CANARY_LEVEL) {
    case 2:
        return " (-fstack-protector-strong)";
    case 1:
        return " (-fstack-protector)";
    default:
        return " (none: kernel lacks CONFIG_STACKPROTECTOR)";
    }
}

static int pool_proc_integrity_show(struct seq_file *m, void *v)
{
    seq_printf(m, "Integrity status: %s\n",
               pool.integrity_compromised ? "COMPROMISED" : "OK");
    seq_printf(m, "Last integrity check: %llu ns\n",
               pool.last_integrity_check);
    seq_printf(m, "Heartbeat count: %u\n", pool.heartbeat_count);
    seq_printf(m, "Checks performed: %u\n",
               pool.heartbeat_count > 0 ? pool.heartbeat_count / 12 : 0);
    /* Report only: the kernel's own tracing and patching rewrite module
     * text, so a change is a fact to look into, not a verdict
     * (pool_telemetry.c) */
    if (pool.text_changes)
        seq_printf(m, "Module text: changed %u time(s) since load "
                   "(CRC32 0x%08x at load, 0x%08x now; reported only)\n",
                   pool.text_changes, pool.text_crc32,
                   pool.text_crc32_last);
    else
        seq_printf(m, "Module text: unchanged since load (CRC32 0x%08x)\n",
                   pool.text_crc32);
    /* T6 / S5: the level actually compiled in, not the level requested.
     * linux/Kbuild:51-59 gates -fstack-protector-strong on the kernel's own
     * CONFIG_STACKPROTECTOR[_STRONG], so the module silently builds at a
     * lower level than intended when the running kernel lacks the config.
     * RT-S05's canary assertion is about the canaries that ARE present, so
     * reading the macro is what makes that claim checkable from outside the
     * build; before this, nothing in the tree read it. */
    seq_printf(m, "Stack canary level: %d%s\n", POOL_STACK_CANARY_LEVEL,
               pool_canary_level_suffix());
    return 0;
}

static int pool_proc_integrity_open(struct inode *inode, struct file *file)
{
    return single_open(file, pool_proc_integrity_show, NULL);
}

static const struct proc_ops pool_proc_integrity_ops = {
    .proc_open = pool_proc_integrity_open,
    .proc_read = seq_read,
    .proc_lseek = seq_lseek,
    .proc_release = single_release,
};

/* ---- /proc/pool/attestation (T3: External attestation hook) ---- */

static int pool_proc_attestation_show(struct seq_file *m, void *v)
{
    int degraded;

    seq_printf(m, "Module: pool.ko\n");
    seq_printf(m, "Protocol version: %d\n", POOL_VERSION);
    seq_printf(m, "Integrity status: %s\n",
               pool.integrity_compromised ? "COMPROMISED" : "OK");
    seq_printf(m, "BN digest status: %s\n",
               pool.bn_digest_ok ? "PASS" : "PENDING");
    seq_printf(m, "Text CRC32: 0x%08x\n", pool.text_crc32);
    seq_printf(m, "Last self-test: %llu ns\n", pool.last_integrity_check);
    seq_printf(m, "Heartbeats since check: %u\n",
               pool.heartbeat_count % 12);
    seq_printf(m, "Node pubkey: ");
    {
        int i;
        for (i = 0; i < POOL_KEY_SIZE; i++)
            seq_printf(m, "%02x", pool.node_pubkey[i]);
    }
    seq_printf(m, "\n");
    seq_printf(m, "Sessions ready: %d\n", pool.sessions_ready);
    /* RT-C06: continuous RNG health test status */
    seq_printf(m, "RNG health failures: %u\n", pool_crypto_rng_failures());
    /* T3: hardware TPM forwarding status */
    seq_printf(m, "Hardware TPM: %s\n",
               pool_tpm_hw_present() ? "present (PCR forwarding active)"
                                     : "absent (software PCR only)");
    /* T7: replicated peer journal chain heads (cross-check against each
     * peer's own /proc/pool/journal to detect journal rewrites).
     * MISC-01: our own degraded chain and every peer's sentinel are named
     * here, so a verifier never mistakes "nothing was hashed" for a match. */
    degraded = pool_journal_degraded();
    if (degraded)
        seq_printf(m, "Journal chain: DEGRADED (entries not hashed)\n");
    {
        int i;
        /*
         * Round-5 (RT-A01): snapshot the peers' journal heads under
         * sessions_lock, the way every other /proc reader in this file
         * does. peer_journal_head is written by the rx thread on every
         * HEARTBEAT with no lock, so reading it here unlocked raced the
         * writer and let the attestation page print a torn or stale value
         * — and the session table itself can be reused underneath the
         * loop. The snapshot is a value copy; formatting happens with no
         * Entity lock held.
         */
        uint64_t heads[POOL_MAX_SESSIONS];
        uint8_t  live[POOL_MAX_SESSIONS];

        mutex_lock(&pool.sessions_lock);
        for (i = 0; i < POOL_MAX_SESSIONS; i++) {
            struct pool_session *s = &pool.sessions[i];
            heads[i] = s->peer_journal_head;
            live[i] = pool_session_usable(s);
        }
        mutex_unlock(&pool.sessions_lock);
        for (i = 0; i < POOL_MAX_SESSIONS; i++) {
            if (!live[i])
                continue;
            /* All-ones is the sentinel pool_journal_add() stamps on an
             * entry it could not hash. */
            if (heads[i] == 0xA5A5A5A5A5A5A5A5ULL)
                seq_printf(m, "Peer journal head [%d]: DEGRADED\n", i);
            else
                seq_printf(m, "Peer journal head [%d]: %016llx\n",
                           i, heads[i]);
        }
    }
    return 0;
}

static int pool_proc_attestation_open(struct inode *inode, struct file *file)
{
    return single_open(file, pool_proc_attestation_show, NULL);
}

static const struct proc_ops pool_proc_attestation_ops = {
    .proc_open = pool_proc_attestation_open,
    .proc_read = seq_read,
    .proc_lseek = seq_lseek,
    .proc_release = single_release,
};

/* ---- /proc/pool/tpm_pcr (T3: Software measurement chain) ---- */

static int pool_proc_tpm_pcr_show(struct seq_file *m, void *v)
{
    uint8_t pcr[32];
    uint32_t count;
    int i;

    pool_tpm_get_pcr(pcr);
    count = pool_tpm_get_extend_count();

    seq_printf(m, "Software PCR (SHA-256 measurement chain)\n");
    seq_printf(m, "Extensions: %u\n", count);
    seq_printf(m, "PCR value: ");
    for (i = 0; i < 32; i++)
        seq_printf(m, "%02x", pcr[i]);
    seq_printf(m, "\n");
    if (pool_tpm_hw_present())
        seq_printf(m, "Hardware TPM: measurements forwarded to PCR 16 (the resettable debug PCR)\n");
    else
        seq_printf(m, "Note: software measurement chain, no hardware TPM found\n");
    /* T3: say what the chain is, so nobody reads it as more */
    seq_printf(m, "Kept by pool.ko: a log of the events it records, not evidence that pool.ko is unmodified\n");
    seq_printf(m, "See spec/RUNTIME_INTEGRITY.md tenet T3\n");
    return 0;
}

static int pool_proc_tpm_pcr_open(struct inode *inode, struct file *file)
{
    return single_open(file, pool_proc_tpm_pcr_show, NULL);
}

static const struct proc_ops pool_proc_tpm_pcr_ops = {
    .proc_open = pool_proc_tpm_pcr_open,
    .proc_read = seq_read,
    .proc_lseek = seq_lseek,
    .proc_release = single_release,
};

/* ---- Init/cleanup ---- */

int pool_sysinfo_init(void)
{
    pool.proc_dir = proc_mkdir("pool", NULL);
    if (!pool.proc_dir) {
        pr_err("POOL: failed to create /proc/pool\n");
        return -ENOMEM;
    }

    /* 0440, not 0444: these pages carry peer addresses, journal entries
     * and the PCR chain head. root (and the pool group, via the 0640
     * device convention) can read them; unprivileged processes cannot. */
    pool.proc_status = proc_create("status", 0440, pool.proc_dir,
                                   &pool_proc_status_ops);
    pool.proc_sessions = proc_create("sessions", 0440, pool.proc_dir,
                                     &pool_proc_sessions_ops);
    pool.proc_telemetry = proc_create("telemetry", 0440, pool.proc_dir,
                                      &pool_proc_telemetry_ops);
    pool.proc_journal = proc_create("journal", 0440, pool.proc_dir,
                                    &pool_proc_journal_ops);
    pool.proc_integrity = proc_create("integrity", 0440, pool.proc_dir,
                                      &pool_proc_integrity_ops);
    pool.proc_attestation = proc_create("attestation", 0440, pool.proc_dir,
                                        &pool_proc_attestation_ops);
    pool.proc_tpm_pcr = proc_create("tpm_pcr", 0440, pool.proc_dir,
                                    &pool_proc_tpm_pcr_ops);

    pr_info("POOL: procfs created at /proc/pool/\n");
    return 0;
}

void pool_sysinfo_cleanup(void)
{
    if (pool.proc_tpm_pcr)
        proc_remove(pool.proc_tpm_pcr);
    if (pool.proc_attestation)
        proc_remove(pool.proc_attestation);
    if (pool.proc_integrity)
        proc_remove(pool.proc_integrity);
    if (pool.proc_journal)
        proc_remove(pool.proc_journal);
    if (pool.proc_telemetry)
        proc_remove(pool.proc_telemetry);
    if (pool.proc_sessions)
        proc_remove(pool.proc_sessions);
    if (pool.proc_status)
        proc_remove(pool.proc_status);
    if (pool.proc_dir)
        proc_remove(pool.proc_dir);
}
