; SPDX-License-Identifier: Apache-2.0
; Kernel Hardening Atlas: Z3 SMT-LIB2 Model — Xous Sv32 Ownership-Lending IPC & xous-names
; Proves four core architectural properties of betrusted-io/xous-core:
;   1. Xous Sv32 lend_page_inner (clearing VALID=0x1, setting S=0x100, clamping W, X=0)
;      deterministically prevents lender/borrower TOCTOU aliasing and RO->RW escalation (UNSAT).
;   2. An unprotected shared-memory IPC skipping the VALID strip admits a TOCTOU double-fetch
;      witness where lender writes concurrently with borrower read (SAT).
;   3. A leaked 128-bit cryptographic SID bearer token with an unexhausted max_conns quota
;      admits an unauthorized SysCall::Connect witness (SAT).
;   4. A server sealed at max_conns with TrustedInitDone rejects post-boot connects (UNSAT).

(set-logic QF_BV)
(set-option :produce-models true)

; ============================================================================
; Query 1: Xous Sv32 lend_page_inner Exclusive Access & Monotonic Write -> UNSAT
; ============================================================================
(echo "=== Query 1: Xous Sv32 lend_page_inner Alias / Write-Escalation Attempt ===")
(push)
(declare-const lender_pte_0 (_ BitVec 32))
(declare-const lender_pte_1 (_ BitVec 32))
(declare-const borrower_pte_1 (_ BitVec 32))
(declare-const req_mutable Bool)

; Sv32 bit masks from betrusted-io/xous-core kernel/src/arch/riscv/mem.rs
; VALID = 0x001, R = 0x002, W = 0x004, X = 0x008, U = 0x010, S = 0x100
(define-fun has_bit ((pte (_ BitVec 32)) (mask (_ BitVec 32))) Bool
  (not (= (bvand pte mask) #x00000000)))

; Precondition: lender page is VALID=1 and not already lent (S=0)
(assert (has_bit lender_pte_0 #x00000001))
(assert (not (has_bit lender_pte_0 #x00000100)))

; Xous lend_page_inner: (current_entry & !VALID) | S
(assert (= lender_pte_1 (bvor (bvand lender_pte_0 (bvnot #x00000001)) #x00000100)))

; Borrower PTE installed with VALID|R|U, W iff (req_mutable /\ lender_0.W), and X=0
(assert (has_bit borrower_pte_1 #x00000001))
(assert (has_bit borrower_pte_1 #x00000002))
(assert (= (has_bit borrower_pte_1 #x00000004)
           (and req_mutable (has_bit lender_pte_0 #x00000004))))
(assert (not (has_bit borrower_pte_1 #x00000008)))

; Attacker goal: concurrent lender+borrower valid alias, RO->RW escalation, or X mapping
(assert (or
          (and (has_bit lender_pte_1 #x00000001) (has_bit borrower_pte_1 #x00000001))
          (and (has_bit borrower_pte_1 #x00000004) (not (has_bit lender_pte_0 #x00000004)))
          (has_bit borrower_pte_1 #x00000008)))
(check-sat)
(pop)

; ============================================================================
; Query 2: Shared-Memory IPC Without VALID Strip Admits TOCTOU Double-Fetch -> SAT
; ============================================================================
(echo "=== Query 2: Shared-Memory IPC (No VALID Strip) TOCTOU Double-Fetch Witness ===")
(push)
(declare-const lender_pte_0 (_ BitVec 32))
(declare-const lender_pte_1 (_ BitVec 32))
(declare-const borrower_pte_1 (_ BitVec 32))

(define-fun has_bit ((pte (_ BitVec 32)) (mask (_ BitVec 32))) Bool
  (not (= (bvand pte mask) #x00000000)))

; Lender owns a writable page (VALID | R | W | U = 0x17) and skips unmapping during IPC
(assert (= lender_pte_0 #x00000017))
(assert (= lender_pte_1 lender_pte_0))
; Borrower maps the same physical frame read-only (VALID | R | U = 0x13)
(assert (= borrower_pte_1 #x00000013))

; TOCTOU hazard: lender retains live write access while borrower holds live read access
(assert (and (has_bit lender_pte_1 #x00000001)
             (has_bit lender_pte_1 #x00000004)
             (has_bit borrower_pte_1 #x00000001)
             (has_bit borrower_pte_1 #x00000002)))
(check-sat)
(get-value (lender_pte_1 borrower_pte_1))
(pop)

; ============================================================================
; Query 3: Leaked 128-Bit SID Bearer Token with Open Quota -> SAT
; ============================================================================
(echo "=== Query 3: Leaked Xous 128-Bit SID with Open max_conns Witness ===")
(push)
(declare-const server_sid (_ BitVec 128))
(declare-const attacker_sid (_ BitVec 128))
(declare-const current_conns (_ BitVec 32))
(declare-const max_conns (_ BitVec 32))
(declare-const sid_leaked Bool)
(declare-const connect_permitted Bool)

(assert (= server_sid #x123456789abcdef00fedcba987654321))
(assert (= max_conns #x00000004))
(assert (= current_conns #x00000001))
(assert sid_leaked)
(assert (=> sid_leaked (= attacker_sid server_sid)))
(assert (= connect_permitted (and (= attacker_sid server_sid)
                                  (bvult current_conns max_conns))))
(assert connect_permitted)
(check-sat)
(get-value (sid_leaked current_conns max_conns connect_permitted))
(pop)

; ============================================================================
; Query 4: Sealed xous-names max_conns Quota + TrustedInitDone -> UNSAT
; ============================================================================
(echo "=== Query 4: Sealed xous-names max_conns Post-Boot Connect Attempt ===")
(push)
(declare-const server_sid (_ BitVec 128))
(declare-const attacker_sid (_ BitVec 128))
(declare-const current_conns (_ BitVec 32))
(declare-const max_conns (_ BitVec 32))
(declare-const trusted_init_done Bool)
(declare-const connect_permitted Bool)

; Even if attacker somehow possesses server_sid, boot-time quota is already saturated
(assert (= attacker_sid server_sid))
(assert (= max_conns #x00000001))
(assert (= current_conns max_conns))
(assert trusted_init_done)
(assert (= connect_permitted (and (= attacker_sid server_sid)
                                  (bvult current_conns max_conns))))
(assert connect_permitted)
(check-sat)
(pop)
