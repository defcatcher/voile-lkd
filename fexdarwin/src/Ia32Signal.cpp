// SPDX-License-Identifier: MIT
// Signal frames of a handler registered through int $0x80 (SA_IA32_ABI), and sigreturn/rt_sigreturn for them.
// Layouts and register setup follow arch/x86/kernel/signal_32.c, arch/x86/include/asm/sigframe.h and
// arch/x86/kernel/fpu/signal.c of Linux v6.12: a fsave header, then the FXSAVE/XSAVE image, below the frame.
#include "DarwinSignalDelegator.h"
#include "GuestSignalAbi.h"
#include "Host.h"
#include "LkdGlue.h"

#include <lkd/abi_x64.h>
#include <lkd/ia32_siginfo.h>
#include <lkd/lkd.h>

#include <FEXCore/Core/X86Enums.h>

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace X = FEXCore::X86State;
using FEXCore::Core::CPUState;

namespace {
struct SigContext32 {
  uint16_t gs, gsh, fs, fsh, es, esh, ds, dsh;
  uint32_t di, si, bp, sp, bx, dx, cx, ax, trapno, err, ip;
  uint16_t cs, csh;
  uint32_t flags, sp_at_signal;
  uint16_t ss, ssh;
  uint32_t fpstate, oldmask, cr2;
};
static_assert(sizeof(SigContext32) == 88, "sigcontext_32");

struct SigFrame32 {
  uint32_t pretcode;
  int32_t sig;
  SigContext32 sc;
  uint8_t fpstate_unused[624];
  uint32_t extramask;
  uint8_t retcode[8];
};
static_assert(sizeof(SigFrame32) == 732, "sigframe_ia32");

using SigInfo32 = lkd_ia32_siginfo;

struct UContext32 {
  uint32_t uc_flags, uc_link;
  uint32_t ss_sp;
  int32_t ss_flags;
  uint32_t ss_size;
  SigContext32 mcontext;
  uint32_t sigmask[2];
};
static_assert(sizeof(UContext32) == 116, "ucontext_ia32");

struct RtSigFrame32 {
  uint32_t pretcode;
  int32_t sig;
  uint32_t pinfo, puc;
  SigInfo32 info;
  UContext32 uc;
  uint8_t retcode[8];
};
static_assert(sizeof(RtSigFrame32) == 268, "rt_sigframe_ia32");

// struct fregs_state plus the status and magic words of _fpstate_32: the fsave image in front of the fxsave area.
struct Fsave32 {
  uint32_t cwd, swd, twd, fip, fcs, foo, fos;
  uint8_t st[8][10];
  uint16_t status, magic;
};
static_assert(sizeof(Fsave32) == 112, "fregs_state");

// The XSAVE image (FXSAVE, header, AVX) without the trailing magic2.
constexpr uint32_t XstateSize = sizeof(Linux::XState) - sizeof(uint32_t);
static_assert(XstateSize == 832);

constexpr uint32_t IA32_NR_sigreturn = 119, IA32_NR_rt_sigreturn = 173;
// X86_EFLAGS_AC|OF|DF|TF|SF|ZF|AF|PF|CF|RF: what a handler may change (FIX_EFLAGS).
constexpr uint32_t FixEflags = (1u << 18) | (1u << 11) | (1u << 10) | (1u << 8) | (1u << 7) | (1u << 6) | (1u << 4) |
                               (1u << 2) | (1u << 0) | (1u << 16);

// twd_fxsr_to_i387: the 2-bit tags of the fsave tag word from the abridged tag byte and the registers.
uint32_t FullTagWord(const Linux::FxSave& Fx) {
  const unsigned Tos = (Fx.fsw >> 11) & 7;
  uint32_t Ret = 0;
  for (unsigned I = 0; I < 8; ++I) {
    uint32_t Tag = 3; // empty
    if (Fx.ftw & (1u << I)) {
      const uint8_t* St = Fx.st[(I - Tos) & 7];
      uint64_t Significand;
      uint16_t Exponent;
      memcpy(&Significand, St, 8);
      memcpy(&Exponent, St + 8, 2);
      Exponent &= 0x7fff;
      if (Exponent == 0x7fff) Tag = 2;
      else if (Exponent == 0) Tag = Significand == 0 ? 1 : 2;
      else Tag = (Significand >> 63) ? 0 : 2;
    }
    Ret |= Tag << (2 * I);
  }
  return Ret | 0xffff0000u;
}

// Base of a segment a 32-bit context loads: 0 for a null selector, the descriptor's base otherwise.
uint32_t SegmentBase(CPUState& St, uint16_t Selector) {
  // The engine's GDT has 32 entries: a selector past it (the handler may put anything into sigcontext) has no base.
  if ((Selector >> 3) == 0 || (Selector >> 3) >= 32) return 0;
  return CPUState::CalculateGDTBase(*CPUState::GetSegmentFromIndex(St, Selector));
}

// reload_segments: only a selector the handler changed is loaded again.
template<typename T>
void Reload(CPUState& St, uint16_t& Current, T& Cached, uint16_t Wanted) {
  const uint16_t Selector = Wanted | 3;
  if (Current == Selector) return;
  Current = Selector;
  Cached = SegmentBase(St, Selector);
}
} // namespace

int Ia32FrameBuild(GuestThread* T, const lkd_delivery* D) {
  CancelGuardStep(T);
  auto* Th = T->State;
  auto& St = Th->CurrentFrame->State;
  const bool Rt = D->flags & LX_SA_SIGINFO;
  const bool Fault = T->FaultSignal == D->signo && T->FaultTrapNo != Linux::TRAP_DB && T->FaultTrapNo != Linux::TRAP_BP &&
                     T->FaultTrapNo != Linux::TRAP_OF;
  const uint32_t EFlags = (GuestEflags(Th) & ~GUEST_EFLAGS_RF) | (Fault ? GUEST_EFLAGS_RF : 0);
  const uint32_t InterruptedSp = static_cast<uint32_t>(St.gregs[X::REG_RSP]);

  // get_sigframe: no red zone; fpu__alloc_mathframe; then (sp + 4) % 16 == 0 at handler entry.
  uint32_t Sp = D->use_altstack ? static_cast<uint32_t>(D->altstack.ss_sp + D->altstack.ss_size) : InterruptedSp;
  const uint32_t FxAddr = (Sp - static_cast<uint32_t>(sizeof(Linux::XState))) & ~63u;
  const uint32_t FpAddr = FxAddr - static_cast<uint32_t>(sizeof(Fsave32));
  const uint32_t Size = Rt ? sizeof(RtSigFrame32) : sizeof(SigFrame32);
  const uint32_t FrameAddr = ((FpAddr - Size + 4) & ~15u) - 4;

  Linux::XState Xs;
  SaveGuestFpState(Th, &Xs);
  Xs.fx.xstate_size = XstateSize;
  Xs.fx.extended_size = sizeof(Linux::XState) + sizeof(Fsave32);

  Fsave32 Fs {};
  Fs.cwd = Xs.fx.fcw | 0xffff0000u;
  Fs.swd = Xs.fx.fsw | 0xffff0000u;
  Fs.twd = FullTagWord(Xs.fx);
  Fs.fos = 0xffff0000u;
  for (int I = 0; I < 8; ++I) memcpy(Fs.st[I], Xs.fx.st[I], 10);
  Fs.status = Xs.fx.fsw;
  Fs.magic = 0; // X86_FXSR_MAGIC

  SigContext32 Sc {};
  Sc.gs = St.gs_idx; Sc.fs = St.fs_idx; Sc.es = St.es_idx; Sc.ds = St.ds_idx;
  Sc.di = St.gregs[X::REG_RDI]; Sc.si = St.gregs[X::REG_RSI]; Sc.bp = St.gregs[X::REG_RBP]; Sc.sp = InterruptedSp;
  Sc.bx = St.gregs[X::REG_RBX]; Sc.dx = St.gregs[X::REG_RDX]; Sc.cx = St.gregs[X::REG_RCX]; Sc.ax = St.gregs[X::REG_RAX];
  Sc.trapno = T->FaultTrapNo;
  Sc.err = T->FaultErr;
  Sc.ip = St.rip;
  Sc.cs = St.cs_idx;
  Sc.flags = EFlags;
  Sc.sp_at_signal = InterruptedSp;
  Sc.ss = St.ss_idx;
  Sc.fpstate = FpAddr;
  Sc.oldmask = static_cast<uint32_t>(D->old_mask);
  Sc.cr2 = T->FaultTrapNo == Linux::TRAP_PF ? T->FaultAddr : 0;

  if (lkd_user_write(FpAddr, &Fs, sizeof Fs) != 0 || lkd_user_write(FxAddr, &Xs, sizeof Xs) != 0) return -LX_EFAULT;

  if (Rt) {
    RtSigFrame32 Fr {};
    Fr.sig = D->signo;
    Fr.pinfo = FrameAddr + offsetof(RtSigFrame32, info);
    Fr.puc = FrameAddr + offsetof(RtSigFrame32, uc);
    lkd_siginfo_to_ia32(&D->info, &Fr.info);
    Fr.uc.uc_flags = Linux::UC_FP_XSTATE;
    Fr.uc.ss_sp = D->altstack.ss_sp;
    Fr.uc.ss_flags = D->altstack.ss_flags;
    Fr.uc.ss_size = D->altstack.ss_size;
    Fr.uc.mcontext = Sc;
    Fr.uc.sigmask[0] = static_cast<uint32_t>(D->old_mask);
    Fr.uc.sigmask[1] = static_cast<uint32_t>(D->old_mask >> 32);
    // movl $__NR_ia32_rt_sigreturn, %eax; int $0x80
    const uint8_t Code[8] = {0xb8, IA32_NR_rt_sigreturn, 0, 0, 0, 0xcd, 0x80, 0};
    memcpy(Fr.retcode, Code, sizeof Code);
    // Without SA_RESTORER Linux returns through the vDSO stub.
    Fr.pretcode = (D->flags & LX_SA_RESTORER) ? D->restorer
                  : G->Ia32SigReturn          ? G->Ia32SigReturn + 16
                                              : FrameAddr + offsetof(RtSigFrame32, retcode);
    if (lkd_user_write(FrameAddr, &Fr, sizeof Fr) != 0) return -LX_EFAULT;
  } else {
    SigFrame32 Fr {};
    Fr.sig = D->signo;
    Fr.sc = Sc;
    Fr.extramask = static_cast<uint32_t>(D->old_mask >> 32);
    // popl %eax; movl $__NR_ia32_sigreturn, %eax; int $0x80
    const uint8_t Code[8] = {0x58, 0xb8, IA32_NR_sigreturn, 0, 0, 0, 0xcd, 0x80};
    memcpy(Fr.retcode, Code, sizeof Code);
    Fr.pretcode = (D->flags & LX_SA_RESTORER) ? D->restorer
                  : G->Ia32SigReturn          ? G->Ia32SigReturn
                                              : FrameAddr + offsetof(SigFrame32, retcode);
    if (lkd_user_write(FrameAddr, &Fr, sizeof Fr) != 0) return -LX_EFAULT;
  }

  St.rip = static_cast<uint32_t>(D->handler);
  St.gregs[X::REG_RSP] = FrameAddr;
  St.gregs[X::REG_RAX] = static_cast<uint32_t>(D->signo); // -mregparm=3
  St.gregs[X::REG_RDX] = Rt ? FrameAddr + offsetof(RtSigFrame32, info) : 0;
  St.gregs[X::REG_RCX] = Rt ? FrameAddr + offsetof(RtSigFrame32, uc) : 0;
  LoadGuestCodeSegments(St, GUEST_USER32_CS);
  St.ds_idx = St.es_idx = GUEST_USER_DS;
  St.ds_cached = St.es_cached = 0;
  St.flags[X::RFLAG_DF_RAW_LOC] = 1; // DF clear (FEX stores DF as +1/-1)
  St.flags[X::RFLAG_RF_LOC] = 0;
  St.flags[X::RFLAG_TF_RAW_LOC] = 0;
  ResetGuestFpForHandler(Th);
  T->SyscallSetsRip = true;
  T->FaultErr = T->FaultTrapNo = T->FaultAddr = 0;
  T->FaultSignal = 0;
  return 0;
}

int Ia32FrameRestore(GuestThread* T, uint32_t Nr, uint64_t* SavedMask, struct lx_stack_t* SavedStack) {
  auto* Th = T->State;
  auto& St = Th->CurrentFrame->State;
  const uint32_t Sp = static_cast<uint32_t>(St.gregs[X::REG_RSP]);
  SigContext32 Sc;
  memset(SavedStack, 0, sizeof *SavedStack); // sigreturn leaves the alternate stack as it is
  if (Nr == IA32_NR_rt_sigreturn) {
    // The handler's ret popped pretcode.
    RtSigFrame32 Fr;
    if (lkd_user_read(static_cast<uint32_t>(Sp - 4), &Fr, sizeof Fr) != 0) return -LX_EFAULT;
    Sc = Fr.uc.mcontext;
    *SavedMask = Fr.uc.sigmask[0] | static_cast<uint64_t>(Fr.uc.sigmask[1]) << 32;
    SavedStack->ss_sp = Fr.uc.ss_sp;
    SavedStack->ss_flags = Fr.uc.ss_flags;
    SavedStack->ss_size = Fr.uc.ss_size;
  } else {
    // ret popped pretcode and the restorer popped sig.
    SigFrame32 Fr;
    if (lkd_user_read(static_cast<uint32_t>(Sp - 8), &Fr, sizeof Fr) != 0) return -LX_EFAULT;
    Sc = Fr.sc;
    *SavedMask = Sc.oldmask | static_cast<uint64_t>(Fr.extramask) << 32;
  }

  Linux::XState Xs;
  bool HasFp = false;
  if (Sc.fpstate) {
    Fsave32 Fs;
    const uint32_t FxAddr = Sc.fpstate + sizeof(Fsave32);
    if (lkd_user_read(Sc.fpstate, &Fs, sizeof Fs) != 0 || lkd_user_read(FxAddr, &Xs, XstateSize) != 0) return -LX_EFAULT;
    // convert_to_fxsr: the legacy x87 environment and registers win over the ones in the fxsave image.
    Xs.fx.fcw = static_cast<uint16_t>(Fs.cwd);
    Xs.fx.fsw = static_cast<uint16_t>(Fs.swd);
    uint8_t Abridged = 0;
    for (int I = 0; I < 8; ++I) {
      if (((Fs.twd >> (2 * I)) & 3) != 3) Abridged |= 1u << I;
      memset(Xs.fx.st[I], 0, sizeof Xs.fx.st[I]);
      memcpy(Xs.fx.st[I], Fs.st[I], 10);
    }
    Xs.fx.ftw = Abridged;
    HasFp = true;
  }

  St.gregs[X::REG_RBX] = Sc.bx; St.gregs[X::REG_RCX] = Sc.cx; St.gregs[X::REG_RDX] = Sc.dx;
  St.gregs[X::REG_RSI] = Sc.si; St.gregs[X::REG_RDI] = Sc.di; St.gregs[X::REG_RBP] = Sc.bp;
  St.gregs[X::REG_RAX] = Sc.ax; St.gregs[X::REG_RSP] = Sc.sp;
  St.rip = Sc.ip;
  const uint32_t EFlags = (GuestEflags(Th) & ~FixEflags) | (Sc.flags & FixEflags);
  G->CTX->SetFlagsFromCompactedEFLAGS(Th, EFlags & ~GUEST_EFLAGS_RF);
  LoadGuestCodeSegments(St, Sc.cs | 3);
  Reload(St, St.gs_idx, St.gs_cached, Sc.gs);
  Reload(St, St.fs_idx, St.fs_cached, Sc.fs);
  Reload(St, St.ds_idx, St.ds_cached, Sc.ds);
  Reload(St, St.es_idx, St.es_cached, Sc.es);
  if (HasFp) {
    RestoreGuestFpState(Th, &Xs);
  } else {
    ResetGuestFpForHandler(Th); // fpu__restore_sig with no frame: the initial FP state
  }
  T->SyscallSetsRip = true;
  return 0;
}
