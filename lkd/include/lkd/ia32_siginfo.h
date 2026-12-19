/* struct compat_siginfo of an i386 task, for the signal frame (engine) and for rt_sigtimedwait (LKD): the body of
 * copy_siginfo_to_external32 with siginfo_layout(), kernel/signal.c Linux v6.12. */
#ifndef LKD_IA32_SIGINFO_H
#define LKD_IA32_SIGINFO_H

#include <stdint.h>
#include <string.h>

#include <lkd/abi_x64.h>

struct lkd_ia32_siginfo {
    int32_t si_signo, si_errno, si_code;
    uint32_t fields[29];
};
#ifdef __cplusplus
static_assert(sizeof(struct lkd_ia32_siginfo) == 128, "compat_siginfo");
#else
_Static_assert(sizeof(struct lkd_ia32_siginfo) == 128, "compat_siginfo");
#endif

static inline void lkd_siginfo_to_ia32(const struct lx_siginfo *in, struct lkd_ia32_siginfo *out)
{
    memset(out, 0, sizeof *out);
    out->si_signo = in->si_signo;
    out->si_errno = in->si_errno;
    out->si_code = in->si_code;
    const int sig = in->si_signo, code = in->si_code;
    uint32_t *f = out->fields;
    const int kernel = code > LX_SI_USER && code < LX_SI_KERNEL;
    if (kernel && (sig == LX_SIGILL || sig == LX_SIGFPE || sig == LX_SIGSEGV || sig == LX_SIGBUS || sig == LX_SIGTRAP)) {
        f[0] = (uint32_t)in->u.fault.addr;
    } else if (kernel && sig == LX_SIGCHLD) {
        f[0] = (uint32_t)in->u.chld.pid;
        f[1] = in->u.chld.uid;
        f[2] = (uint32_t)in->u.chld.status;
        f[3] = (uint32_t)in->u.chld.utime;
        f[4] = (uint32_t)in->u.chld.stime;
    } else if (kernel && sig == LX_SIGSYS) {
        f[0] = (uint32_t)in->u.sys.call_addr;
        f[1] = (uint32_t)in->u.sys.syscall;
        f[2] = in->u.sys.arch;
    } else if ((kernel && sig == LX_SIGPOLL) || code == LX_SI_SIGIO) {
        f[0] = (uint32_t)in->u.poll.band;
        f[1] = (uint32_t)in->u.poll.fd;
    } else if (code == LX_SI_TIMER) {
        f[0] = (uint32_t)in->u.timer.tid;
        f[1] = (uint32_t)in->u.timer.overrun;
        f[2] = (uint32_t)in->u.timer.sigval;
    } else if (code < 0) {
        f[0] = (uint32_t)in->u.rt.pid;
        f[1] = in->u.rt.uid;
        f[2] = (uint32_t)in->u.rt.sigval;
    } else {
        f[0] = (uint32_t)in->u.kill.pid;
        f[1] = in->u.kill.uid;
    }
}

#endif
