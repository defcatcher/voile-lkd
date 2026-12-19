/* compat.c: the i386 views of ptrace: what a tracer that called through int $0x80 reads and writes, and the
 * 32-bit register sets of a tracee running in 32-bit mode. Owner: ptrace.
 *
 * Models arch/x86/kernel/ptrace.c getreg32()/putreg32()/genregs32_get()/genregs32_set(),
 * arch/x86/kernel/fpu/regset.c fpregs_get()/fpregs_set() and the fxsr conversions, arch/x86/kernel/tls.c
 * do_get_thread_area()/do_set_thread_area()/regset_tls_*(), and kernel/signal.c
 * post_copy_siginfo_from_user32() of Linux v6.12. All functions work on the slot of a stopped tracee with
 * the table lock held; none of them touches guest memory.
 */
#include <stddef.h>

#include "pt_priv.h"

#define R(field) ((unsigned)offsetof(struct lx_user_regs, field))

/* struct user_regs_struct32, in order: the offset of each word in the 64-bit register set. */
static const unsigned regs32_map[PT32_REGS_WORDS] = {
    R(rbx), R(rcx), R(rdx), R(rsi), R(rdi), R(rbp), R(rax), R(ds), R(es), R(fs), R(gs),
    R(orig_rax), R(rip), R(cs), R(eflags), R(rsp), R(ss),
};

#define USER32_DEBUGREG 252u /* offsetof(struct user32, u_debugreg) */
#define USER32_BYTES 284u    /* sizeof(struct user32) */

_Static_assert(sizeof(struct lx_user_desc) == 16, "user_desc");

/* x86_fsgsbase_read_task(): the base a selector gives in the tracee. Only the TLS entries have one. */
static uint64_t selector_base(const struct pt_slot *s, uint16_t sel)
{
    unsigned idx = sel >> 3;
    if (!(sel & 4) && idx >= PT_TLS_MIN && idx < PT_TLS_MIN + PT_TLS_ENTRIES) return s->tls[idx - PT_TLS_MIN].base_addr;
    return 0;
}

static uint32_t getreg32(const struct pt_slot *s, unsigned word)
{
    return (uint32_t)pt_getreg(&s->regs, regs32_map[word]);
}

static int putreg32(struct pt_slot *s, unsigned word, uint32_t val)
{
    unsigned off = regs32_map[word];
    int e = pt_putreg(&s->regs, off, val);
    if (e) return e;
    /* a 32-bit tracer writing FS or GS also updates the base */
    if (off == R(fs)) s->regs.fs_base = selector_base(s, (uint16_t)val);
    if (off == R(gs)) s->regs.gs_base = selector_base(s, (uint16_t)val);
    s->regs_dirty = 1;
    return 0;
}

int pt32_peekuser(const struct pt_slot *s, uint32_t addr, uint32_t *val)
{
    if (addr < PT32_REGS_WORDS * 4 && !(addr & 3)) { *val = getreg32(s, addr / 4); return 0; }
    /* "case u_debugreg[0] ... u_debugreg[7]": unaligned offsets in the range are accepted too */
    if (addr >= USER32_DEBUGREG && addr <= USER32_DEBUGREG + 7 * 4) {
        *val = (uint32_t)pt_get_debugreg(s, (addr - USER32_DEBUGREG) / 4);
        return 0;
    }
    if (addr > USER32_BYTES || (addr & 3)) return -LX_EIO;
    *val = 0;
    return 0;
}

int pt32_pokeuser(struct pt_slot *s, uint32_t addr, uint32_t val)
{
    if (addr < PT32_REGS_WORDS * 4 && !(addr & 3)) return putreg32(s, addr / 4, val);
    if (addr >= USER32_DEBUGREG && addr <= USER32_DEBUGREG + 7 * 4)
        return pt_set_debugreg(s, (addr - USER32_DEBUGREG) / 4, val);
    if (addr > USER32_BYTES || (addr & 3)) return -LX_EIO;
    return 0; /* the other fields of the virtual struct user are ignored */
}

void pt32_get_gpregs(const struct pt_slot *s, uint32_t w[PT32_REGS_WORDS])
{
    for (unsigned k = 0; k < PT32_REGS_WORDS; k++) w[k] = getreg32(s, k);
}

/* genregs32_set(): word by word, stops at the first error, earlier words stay. */
int pt32_set_gpregs(struct pt_slot *s, const uint32_t *w, unsigned n)
{
    for (unsigned k = 0; k < n; k++) {
        int e = putreg32(s, k, w[k]);
        if (e) return e;
    }
    return 0;
}

/* ---- the i387 environment (struct user_i387_ia32_struct, 108 bytes) -------------------------------- */

static uint16_t rd16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static void wr16(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }
static void wr32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }

static uint32_t twd_fxsr_to_i387(const uint8_t *fx)
{
    unsigned tos = (rd16(fx + 2) >> 11) & 7;
    unsigned twd = rd16(fx + 4);
    uint32_t ret = 0xffff0000u;
    for (unsigned i = 0; i < 8; i++, twd >>= 1) {
        unsigned tag = 3; /* empty */
        if (twd & 1) {
            const uint8_t *st = fx + 32 + ((i - tos) & 7) * 16;
            uint16_t exp = rd16(st + 8) & 0x7fff;
            if (exp == 0x7fff) tag = 2;
            else if (exp == 0) tag = (rd32(st) | rd32(st + 4)) ? 2 : 1;
            else tag = (rd16(st + 6) & 0x8000) ? 0 : 2;
        }
        ret |= tag << (2 * i);
    }
    return ret;
}

static uint16_t twd_i387_to_fxsr(uint16_t twd)
{
    unsigned tmp = (uint16_t)~twd;
    tmp = (tmp | (tmp >> 1)) & 0x5555;
    tmp = (tmp | (tmp >> 1)) & 0x3333;
    tmp = (tmp | (tmp >> 2)) & 0x0f0f;
    tmp = (tmp | (tmp >> 4)) & 0x00ff;
    return (uint16_t)tmp;
}

void pt32_get_i387(const struct pt_slot *s, uint8_t env[PT32_I387_BYTES])
{
    const uint8_t *fx = s->fx;
    wr32(env, rd16(fx) | 0xffff0000u);
    wr32(env + 4, rd16(fx + 2) | 0xffff0000u);
    wr32(env + 8, twd_fxsr_to_i387(fx));
    wr32(env + 12, rd32(fx + 8));                                /* fip = rip */
    wr32(env + 16, (uint16_t)s->regs.cs);                        /* fcs */
    wr32(env + 20, rd32(fx + 16));                               /* foo = rdp */
    wr32(env + 24, (uint16_t)s->regs.ds | 0xffff0000u);          /* fos */
    for (int i = 0; i < 8; i++) memcpy(env + 28 + i * 10, fx + 32 + i * 16, 10);
}

void pt32_set_i387(struct pt_slot *s, const uint8_t env[PT32_I387_BYTES])
{
    uint8_t *fx = s->fx;
    wr16(fx, (uint16_t)rd32(env));
    wr16(fx + 2, (uint16_t)rd32(env + 4));
    wr16(fx + 4, twd_i387_to_fxsr((uint16_t)rd32(env + 8)));
    wr16(fx + 6, (uint16_t)(rd32(env + 16) >> 16));              /* fop */
    uint64_t rip = rd32(env + 12), rdp = rd32(env + 20);
    memcpy(fx + 8, &rip, 8);
    memcpy(fx + 16, &rdp, 8);
    for (int i = 0; i < 8; i++) memcpy(fx + 32 + i * 16, env + 28 + i * 10, 10);
    if (s->xs_ok) {
        memcpy(s->xs, fx, 464);
        s->xs[512] |= 1; /* XFEATURE_MASK_FP is present */
    }
    s->fx_dirty = 1;
}

/* ---- TLS entries ------------------------------------------------------------------------------------ */

#define DESC_FLAGS (LX_USER_DESC_SEG_32BIT | (3u << 1) | LX_USER_DESC_READ_EXEC_ONLY | \
                    LX_USER_DESC_LIMIT_IN_PAGES | LX_USER_DESC_USEABLE)

/* LDT_empty() and LDT_zero(). */
static int desc_clears(const struct lx_user_desc *d)
{
    uint32_t f = d->flags & (LX_USER_DESC_LM - 1);
    return !d->base_addr && !d->limit && (!f || f == (LX_USER_DESC_READ_EXEC_ONLY | LX_USER_DESC_SEG_NOT_PRESENT));
}

static int desc_okay(const struct lx_user_desc *d)
{
    if (desc_clears(d)) return 1;
    return (d->flags & LX_USER_DESC_SEG_32BIT) && LX_USER_DESC_CONTENTS(d->flags) <= 1 &&
           !(d->flags & LX_USER_DESC_SEG_NOT_PRESENT);
}

/* set_tls_desc() for one entry, then the reload of the segment registers that hold its selector. */
static void set_desc(struct pt_slot *s, unsigned idx, const struct lx_user_desc *d)
{
    struct lx_user_desc *e = &s->tls[idx - PT_TLS_MIN];
    int clear = desc_clears(d);
    e->entry_number = idx;
    e->base_addr = clear ? 0 : d->base_addr;
    e->limit = clear ? 0 : d->limit & 0xfffffu;
    e->flags = clear ? LX_USER_DESC_READ_EXEC_ONLY | LX_USER_DESC_SEG_NOT_PRESENT : d->flags & DESC_FLAGS;
    s->tls_dirty = 1;
    uint16_t sel = (uint16_t)((idx << 3) | 3);
    if (s->regs.fs == sel) { if (clear) s->regs.fs = 0; s->regs.fs_base = e->base_addr; s->regs_dirty = 1; }
    if (s->regs.gs == sel) { if (clear) s->regs.gs = 0; s->regs.gs_base = e->base_addr; s->regs_dirty = 1; }
    if (clear && s->regs.ds == sel) { s->regs.ds = 0; s->regs_dirty = 1; }
    if (clear && s->regs.es == sel) { s->regs.es = 0; s->regs_dirty = 1; }
}

int pt_get_thread_area(const struct pt_slot *s, int idx, struct lx_user_desc *out)
{
    if (idx < PT_TLS_MIN || idx >= PT_TLS_MIN + PT_TLS_ENTRIES) return -LX_EINVAL;
    *out = s->tls[idx - PT_TLS_MIN];
    return 0;
}

int pt_set_thread_area(struct pt_slot *s, int idx, const struct lx_user_desc *d)
{
    if (!desc_okay(d)) return -LX_EINVAL;
    if (idx < PT_TLS_MIN || idx >= PT_TLS_MIN + PT_TLS_ENTRIES) return -LX_EINVAL;
    set_desc(s, (unsigned)idx, d);
    return 0;
}

int pt_set_tls_regset(struct pt_slot *s, const struct lx_user_desc *d, unsigned n)
{
    for (unsigned i = 0; i < n; i++)
        if (!desc_okay(&d[i])) return -LX_EINVAL;
    for (unsigned i = 0; i < n; i++) set_desc(s, PT_TLS_MIN + i, &d[i]);
    return 0;
}

/* ---- compat_siginfo --------------------------------------------------------------------------------- */

/* post_copy_siginfo_from_user32(): the reverse of lkd_siginfo_to_ia32(), by the same layouts. */
void pt_siginfo_from_ia32(const struct lkd_ia32_siginfo *in, struct lx_siginfo *out)
{
    memset(out, 0, sizeof *out);
    out->si_signo = in->si_signo;
    out->si_errno = in->si_errno;
    out->si_code = in->si_code;
    const int sig = in->si_signo, code = in->si_code;
    const uint32_t *f = in->fields;
    const int kernel = code > LX_SI_USER && code < LX_SI_KERNEL;
    if (kernel && (sig == LX_SIGILL || sig == LX_SIGFPE || sig == LX_SIGSEGV || sig == LX_SIGBUS || sig == LX_SIGTRAP)) {
        out->u.fault.addr = f[0];
    } else if (kernel && sig == LX_SIGCHLD) {
        out->u.chld.pid = (int32_t)f[0];
        out->u.chld.uid = f[1];
        out->u.chld.status = (int32_t)f[2];
        out->u.chld.utime = (int32_t)f[3];
        out->u.chld.stime = (int32_t)f[4];
    } else if (kernel && sig == LX_SIGSYS) {
        out->u.sys.call_addr = f[0];
        out->u.sys.syscall = (int32_t)f[1];
        out->u.sys.arch = f[2];
    } else if ((kernel && sig == LX_SIGPOLL) || code == LX_SI_SIGIO) {
        out->u.poll.band = (int32_t)f[0];
        out->u.poll.fd = (int32_t)f[1];
    } else if (code == LX_SI_TIMER) {
        out->u.timer.tid = (int32_t)f[0];
        out->u.timer.overrun = (int32_t)f[1];
        out->u.timer.sigval = f[2];
    } else if (code < 0) {
        out->u.rt.pid = (int32_t)f[0];
        out->u.rt.uid = f[1];
        out->u.rt.sigval = f[2];
    } else {
        out->u.kill.pid = (int32_t)f[0];
        out->u.kill.uid = f[1];
    }
}
