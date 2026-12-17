; SPDX-License-Identifier: Apache-2.0
; Kernel Hardening Atlas: Z3 SMT-LIB2 Proof of XNU GL2 SPTM vs. In-Kernel W^X Reachability
; Demonstrates:
;   (1) With GL2 SPTM + TXM below-kernel TCB: W^X violation, locked-page tamper,
;       or unsigned-code execution is UNSAT under an arbitrary EL1 kernel-RW attacker.
;   (2) Without GL2 below-kernel TCB (in-kernel self-protection only): the identical
;       EL1 arbitrary-RW attacker produces a concrete SAT counterexample witness.

(set-logic QF_LIA)
(set-option :produce-models true)

; Page states at step 0 (post-boot lockdown) and step 1 (after EL1 attacker move)
; Page types: 0=unassigned, 1=kernelText (locked), 2=kernelRO (locked),
;             3=pageTable (locked), 4=kernelRWData, 5=txmCode (locked)
(declare-const gl2_sptm_enabled Bool)
(declare-const el1_has_arb_rw Bool)

; Target frame state at t=0 and t=1
(declare-const ptype_0 Int)
(declare-const ptype_1 Int)
(declare-const p_w_0 Bool)
(declare-const p_x_0 Bool)
(declare-const p_w_1 Bool)
(declare-const p_x_1 Bool)
(declare-const txm_signed_0 Bool)
(declare-const txm_signed_1 Bool)

; Attacker action choice at t=0->1:
; action = 0: EL1 data write to writable frame
; action = 1: EL1 direct PTE write attempt
; action = 2: EL1 calls sptm_retype(page, req_type)
(declare-const action Int)
(declare-const req_type Int)
(declare-const direct_w Bool)
(declare-const direct_x Bool)

(define-fun is_locked ((pt Int)) Bool
  (or (= pt 1) (= pt 2) (= pt 3) (= pt 5)))

(define-fun canonical_w ((pt Int)) Bool
  (= pt 4))

(define-fun canonical_x ((pt Int)) Bool
  (or (= pt 1) (= pt 5)))

; Initial post-lockdown invariant at t=0
(assert (and (>= ptype_0 0) (<= ptype_0 5)))
(assert (= p_w_0 (canonical_w ptype_0)))
(assert (= p_x_0 (canonical_x ptype_0)))
(assert (=> (= ptype_0 5) txm_signed_0))
(assert el1_has_arb_rw)
(assert (and (>= action 0) (<= action 2)))
(assert (and (>= req_type 0) (<= req_type 5)))

; Transition semantics
; Action 0: EL1 writes data only; page type and PTE bits never change
(assert (=> (= action 0)
  (and (= ptype_1 ptype_0)
       (= p_w_1 p_w_0)
       (= p_x_1 p_x_0)
       (= txm_signed_1 txm_signed_0))))

; Action 1: EL1 attempts direct PTE overwrite
; - Under GL2 SPTM, hardware SPRR/GXF traps EL1 writes to page-table frames (no change)
; - Without GL2 SPTM, EL1 arbitrary write directly overwrites PTE W/X bits
(assert (=> (and (= action 1) gl2_sptm_enabled)
  (and (= ptype_1 ptype_0)
       (= p_w_1 p_w_0)
       (= p_x_1 p_x_0)
       (= txm_signed_1 txm_signed_0))))

(assert (=> (and (= action 1) (not gl2_sptm_enabled))
  (and (= ptype_1 ptype_0)
       (= p_w_1 direct_w)
       (= p_x_1 direct_x)
       (= txm_signed_1 txm_signed_0))))

; Action 2: EL1 invokes GL2 SPTM retype dispatch
; GL2 enforces: cannot retype locked page; cannot map txmCode unless txm_signed_0
(assert (=> (= action 2)
  (and (= txm_signed_1 txm_signed_0)
       (ite (and (not (is_locked ptype_0))
                 (=> (= req_type 5) txm_signed_0))
            (and (= ptype_1 req_type)
                 (= p_w_1 (canonical_w req_type))
                 (= p_x_1 (canonical_x req_type)))
            (and (= ptype_1 ptype_0)
                 (= p_w_1 p_w_0)
                 (= p_x_1 p_x_0))))))

; Bad states (attacker victory conditions at t=1):
; (a) W^X violation (writable AND executable)
; (b) Locked frame became writable or changed type
; (c) Unsigned page became executable TXM code
(define-fun attack_succeeded () Bool
  (or (and p_w_1 p_x_1)
      (and (is_locked ptype_0) (or p_w_1 (not (= ptype_1 ptype_0))))
      (and (= ptype_1 5) (not txm_signed_1))))

; ============================================================================
; Query 1: Below-Kernel GL2 SPTM Enabled -> MUST BE UNSAT
; ============================================================================
(echo "=== Query 1: GL2 SPTM Enabled (EL1 Arbitrary-RW Attacker) ===")
(push)
(assert gl2_sptm_enabled)
(assert attack_succeeded)
(check-sat)
(pop)

; ============================================================================
; Query 2: In-Kernel Self-Protection Only (No GL2 TCB) -> MUST BE SAT + WITNESS
; ============================================================================
(echo "=== Query 2: In-Kernel Only / No GL2 (EL1 Arbitrary-RW Attacker) ===")
(push)
(assert (not gl2_sptm_enabled))
(assert (= ptype_0 1)) ; Start on locked kernelText page (R-X)
(assert (and p_w_1 p_x_1)) ; Attacker aims for W+X kernel text subversion
(check-sat)
(get-value (gl2_sptm_enabled ptype_0 p_w_0 p_x_0 action p_w_1 p_x_1))
(pop)
