/* stub: kuid_t and the helpers pool_internal.h's ownership fields use */
#ifndef KSTUB_LINUX_UIDGID_H
#define KSTUB_LINUX_UIDGID_H

typedef struct { uid_t val; } kuid_t;

#define INVALID_UID     ((kuid_t){ (uid_t)-1 })
#define GLOBAL_ROOT_UID ((kuid_t){ 0 })

static inline bool uid_eq(kuid_t a, kuid_t b) { return a.val == b.val; }
static inline bool uid_valid(kuid_t u) { return u.val != (uid_t)-1; }

/* <linux/uidgid.h> and <linux/user_namespace.h>: a uid as the initial
 * namespace numbers it, for /proc/pool and the listener report */
struct user_namespace;
extern struct user_namespace init_user_ns;
static inline uid_t from_kuid_munged(struct user_namespace *ns, kuid_t k)
{ (void)ns; return k.val; }

#endif
