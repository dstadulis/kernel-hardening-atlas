-- SPDX-License-Identifier: Apache-2.0
-- Kernel Hardening Atlas: Linux KSPP, OpenBSD, FreeBSD Capsicum & Rust Confinement Proofs
-- Proves monotonic privilege-lattice narrowing, pinsyscalls origin enforcement,
-- Rust ownership aliasing-XOR-mutability safety, and userns attack-surface expansion.

namespace KernelHardening

/-! ### Part 1: Monotonic Confinement Lattice (OpenBSD pledge/unveil, Linux Landlock/seccomp, FreeBSD Capsicum) -/

/-- Characteristic function representing a process's active right set (permitted
    syscalls, pledge promises, filesystem paths, or capability rights). -/
abbrev RightSet := Nat → Bool

/-- Lattice partial order on right sets: `a ⊆ b`. -/
def RightSubset (a b : RightSet) : Prop :=
  ∀ r, a r = true → b r = true

/-- Process confinement state modeled across OpenBSD `pledge(2)`/`unveil(2)`,
    Linux `seccomp-bpf`/`Landlock`, and FreeBSD `cap_enter(2)`/`cap_rights_limit(2)`. -/
structure ConfinementState where
  rights    : RightSet
  sandboxed : Bool

/-- Single confinement or process-inheritance step:
    - `narrow`: applies a restriction mask (`pledge`, `landlock_restrict_self`,
      `seccomp` filter stack, `cap_rights_limit`), intersecting active rights.
    - `enterSandbox`: latches capability/sandbox mode (`cap_enter`, `unveil(NULL, NULL)`).
    - `forkInherit`: child inherits parent's confinement state verbatim. -/
inductive ConfinementStep : ConfinementState → ConfinementState → Prop where
  | narrow (s : ConfinementState) (mask : RightSet) :
      ConfinementStep s { s with rights := fun r => s.rights r && mask r }
  | enterSandbox (s : ConfinementState) :
      ConfinementStep s { s with sandboxed := true }
  | forkInherit (s : ConfinementState) :
      ConfinementStep s s

inductive ConfinementReachable : ConfinementState → ConfinementState → Prop where
  | refl (s : ConfinementState) : ConfinementReachable s s
  | step {s1 s2 s3 : ConfinementState} :
      ConfinementReachable s1 s2 → ConfinementStep s2 s3 → ConfinementReachable s1 s3

/-- Theorem 1 (Monotonic Privilege Lattice Narrowing): Across ANY finite chain of
    `pledge`/`unveil`/`Landlock`/`seccomp`/`Capsicum` restrictions and `fork`
    inheritances:
    (a) active rights can ONLY monotonically shrink (`s'.rights ⊆ s0.rights`),
    (b) any right dropped in `s0` remains permanently dropped, and
    (c) once sandboxed mode is entered, it can never be exited. -/
theorem pledge_landlock_capsicum_monotonic {s0 s : ConfinementState}
    (hreach : ConfinementReachable s0 s) :
    RightSubset s.rights s0.rights ∧
    (∀ r, s0.rights r = false → s.rights r = false) ∧
    (s0.sandboxed = true → s.sandboxed = true) := by
  induction hreach with
  | refl =>
    exact ⟨fun _ h => h, fun _ h => h, id⟩
  | @step s1 s2 _ hstep ih =>
    rcases ih with ⟨hsub, hdrop, hsb⟩
    cases hstep with
    | narrow mask =>
      refine ⟨?_, ?_, hsb⟩
      · intro r hr
        have h1 : s1.rights r = true := (Bool.and_eq_true _ _ |>.mp hr).1
        exact hsub r h1
      · intro r hfalse
        have h1 := hdrop r hfalse
        simp [h1]
    | enterSandbox =>
      exact ⟨hsub, hdrop, fun _ => rfl⟩
    | forkInherit =>
      exact ⟨hsub, hdrop, hsb⟩

/-! ### Part 2: OpenBSD `pinsyscalls(2)` Syscall Origin Enforcement -/

/-- OpenBSD per-process syscall pinning table populated by `execve(2)` / `ld.so`
    mapping each syscall number to its single authorized instruction pointer
    inside `libc.so` (or `none` if unpinned/disallowed). -/
structure PinSyscallsTable where
  pinnedAddr : Nat → Option Nat

/-- Kernel syscall entry validation check in OpenBSD `syscall()` / `mi_syscall()`. -/
def pinSyscallDispatch (tbl : PinSyscallsTable) (syscallNum callPC : Nat) : Bool :=
  match tbl.pinnedAddr syscallNum with
  | some expectedPC => decide (callPC = expectedPC)
  | none            => false

/-- Theorem 2 (`pinsyscalls(2)` Origin Enforcement): If a syscall `sc` is invoked
    from ANY program counter `callPC` outside the exact pinned stub recorded for
    `sc` (e.g., JIT spray, injected shellcode, or ROP gadget), the dispatcher
    unconditionally rejects the syscall (`false`, triggering `SIGABRT` termination). -/
theorem pinsyscalls_origin_enforced (tbl : PinSyscallsTable)
    (sc callPC : Nat)
    (hnotPinned : tbl.pinnedAddr sc ≠ some callPC) :
    pinSyscallDispatch tbl sc callPC = false := by
  unfold pinSyscallDispatch
  cases h : tbl.pinnedAddr sc with
  | none => rfl
  | some expectedPC =>
    simp only [decide_eq_false_iff_not]
    intro heq
    subst heq
    exact hnotPinned h

/-- Converse soundness: when `pinSyscallDispatch` permits a syscall, the call
    origin is guaranteed to equal the exact kernel-recorded stub address. -/
theorem pinsyscalls_permitted_implies_exact_origin (tbl : PinSyscallsTable)
    (sc callPC : Nat)
    (hallow : pinSyscallDispatch tbl sc callPC = true) :
    tbl.pinnedAddr sc = some callPC := by
  unfold pinSyscallDispatch at hallow
  cases h : tbl.pinnedAddr sc with
  | none => simp [h] at hallow
  | some expectedPC =>
    simp [h] at hallow
    subst hallow
    rfl

/-! ### Part 3: Rust Ownership & Disjoint Aliasing Safety (Aliasing XOR Mutability) -/

/-- Contiguous memory interval `[start, start + len)` with positive length. -/
structure MemRegion where
  start : Nat
  len   : Nat
  deriving DecidableEq, Repr

/-- An address `a` belongs to region `r` iff `r.start ≤ a < r.start + r.len`. -/
def MemRegion.contains (r : MemRegion) (a : Nat) : Prop :=
  r.start ≤ a ∧ a < r.start + r.len

/-- Two regions overlap iff they share at least one memory address. -/
def MemRegion.overlaps (r1 r2 : MemRegion) : Prop :=
  ∃ a, r1.contains a ∧ r2.contains a

/-- Borrow kind: shared immutable (`&T`) or exclusive mutable (`&mut T`). -/
inductive BorrowKind where
  | shared
  | mutable
  deriving DecidableEq, Repr

structure ActiveBorrow where
  id     : Nat
  kind   : BorrowKind
  region : MemRegion
  deriving DecidableEq, Repr

/-- Rust borrow-checker aliasing-XOR-mutability invariant:
    no active mutable borrow overlaps any other active borrow (shared or mutable)
    with a distinct borrow identifier. -/
def BorrowSafe (borrows : List ActiveBorrow) : Prop :=
  ∀ b1 ∈ borrows, ∀ b2 ∈ borrows,
    b1.id ≠ b2.id →
    (b1.kind = .mutable ∨ b2.kind = .mutable) →
    ¬ b1.region.overlaps b2.region

/-- Concrete data-race / aliased-mutable-corruption event at address `a`:
    two distinct active borrows touch `a` and at least one is mutable. -/
def HasAliasedMutationHazard (borrows : List ActiveBorrow) (a : Nat) : Prop :=
  ∃ b1 ∈ borrows, ∃ b2 ∈ borrows,
    b1.id ≠ b2.id ∧
    b1.region.contains a ∧
    b2.region.contains a ∧
    (b1.kind = .mutable ∨ b2.kind = .mutable)

/-- Borrow acquisition gate enforced statically by `rustc` / Rust-for-Linux. -/
def CanAcquireBorrow (borrows : List ActiveBorrow) (bNew : ActiveBorrow) : Prop :=
  (∀ b ∈ borrows, b.id ≠ bNew.id) ∧
  (∀ b ∈ borrows,
    (bNew.kind = .mutable ∨ b.kind = .mutable) →
    ¬ bNew.region.overlaps b.region)

theorem acquire_preserves_borrow_safe {borrows : List ActiveBorrow} {bNew : ActiveBorrow}
    (hsafe : BorrowSafe borrows)
    (hcan : CanAcquireBorrow borrows bNew) :
    BorrowSafe (bNew :: borrows) := by
  intro b1 hb1 b2 hb2 hne hmut hov
  simp only [List.mem_cons] at hb1 hb2
  rcases hb1 with rfl | hb1'
  · rcases hb2 with rfl | hb2'
    · exact hne rfl
    · exact hcan.2 b2 hb2' hmut hov
  · rcases hb2 with rfl | hb2'
    · have hovSym : b2.region.overlaps b1.region := by
        rcases hov with ⟨a, h1, h2⟩; exact ⟨a, h2, h1⟩
      have hmutSym : b2.kind = .mutable ∨ b1.kind = .mutable := Or.symm hmut
      exact hcan.2 b1 hb1' hmutSym hovSym
    · exact hsafe b1 hb1' b2 hb2' hne hmut hov

/-- Theorem 3 (Rust Ownership Disjoint Aliasing Safety): Under Rust's borrow
    invariant (`BorrowSafe`), NO address `a` can suffer an aliased mutable write
    or unsynchronized data race across distinct active references. -/
theorem rust_ownership_disjoint_aliasing_safety {borrows : List ActiveBorrow}
    (hsafe : BorrowSafe borrows) (a : Nat) :
    ¬ HasAliasedMutationHazard borrows a := by
  intro ⟨b1, hb1, b2, hb2, hne, hc1, hc2, hmut⟩
  exact hsafe b1 hb1 b2 hb2 hne hmut ⟨a, hc1, hc2⟩

/-! ### Part 4: Linux Unprivileged User Namespaces Attack-Surface Expansion Model -/

/-- Representative kernel syscall / subsystem entrypoints guarded by POSIX capabilities. -/
inductive KernelSubsystem where
  | basicPosixSyscall   -- open/read/write/mmap (unprivileged)
  | netfilterNfTables   -- nf_tables / netfilter (requires ns CAP_NET_ADMIN)
  | overlayfsMount      -- overlayfs / mount (requires ns CAP_SYS_ADMIN)
  | hostModuleLoad      -- init_module (requires init_user_ns CAP_SYS_MODULE)
  deriving DecidableEq, Repr

/-- Privilege context of an unprivileged process with (`allowUserNS = true`) or
    without (`allowUserNS = false`) Linux unprivileged `CLONE_NEWUSER`. -/
def subsystemReachable (allowUserNS : Bool) : KernelSubsystem → Bool
  | .basicPosixSyscall => true
  | .netfilterNfTables => allowUserNS
  | .overlayfsMount    => allowUserNS
  | .hostModuleLoad    => false

/-- Theorem 4 (User Namespace Attack-Surface Expansion): Enabling unprivileged
    Linux user namespaces (`CLONE_NEWUSER`) strictly expands the set of kernel
    subsystems reachable by an unprivileged local attacker — preserving every
    previously reachable surface while exposing `CAP_NET_ADMIN`/`CAP_SYS_ADMIN`-gated
    parsers (`nf_tables`, `overlayfs`) without granting host `CAP_SYS_MODULE`. -/
theorem userns_surface_expansion_model :
    (∀ sub, subsystemReachable false sub = true → subsystemReachable true sub = true) ∧
    (∃ sub, subsystemReachable false sub = false ∧ subsystemReachable true sub = true) ∧
    (subsystemReachable true .hostModuleLoad = false) := by
  refine ⟨?_, ?_, rfl⟩
  · intro sub h
    cases sub <;> simp [subsystemReachable] at h ⊢
  · exact ⟨.netfilterNfTables, rfl, rfl⟩

end KernelHardening
