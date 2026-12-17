; SPDX-License-Identifier: Apache-2.0
; Kernel Hardening Atlas: Z3 SMT-LIB2 Comparative Model — CHERI vs. PAC vs. MTE
; Proves four core architectural distinctions:
;   1. CHERI 128+1 deterministically prevents spatial OOB & pointer forgery (UNSAT).
;   2. PAC-only permits a residual data-only spatial corruption witness (SAT).
;   3. ARM MTE 4-bit tagging admits a finite tag-collision witness (SAT).
;   4. CHERI + Cornucopia revocation deterministically prevents temporal UAF (UNSAT).

(set-logic QF_BV)
(set-option :produce-models true)

; ============================================================================
; Query 1: CHERI Spatial Safety & Tag Unforgeability -> UNSAT
; ============================================================================
(echo "=== Query 1: CHERI 128+1 Spatial OOB / Forgery Attempt ===")
(push)
(declare-const root_base (_ BitVec 32))
(declare-const root_limit (_ BitVec 32))
(declare-const cap_base (_ BitVec 32))
(declare-const cap_limit (_ BitVec 32))
(declare-const access_addr (_ BitVec 32))
(declare-const derived_via_isa Bool)
(declare-const cap_tag Bool)
(declare-const access_permitted Bool)

; Well-formed parent allocation [root_base, root_limit)
(assert (bvule root_base root_limit))

; CHERI architectural rule: valid hardware tag exists ONLY if legitimately derived
; with monotonic bounds (integer forgery or byte corruption forces cap_tag = false)
(assert (= cap_tag (and derived_via_isa
                        (bvule root_base cap_base)
                        (bvule cap_limit root_limit)
                        (bvule cap_base cap_limit))))

; CHERI load/store hardware gate: requires valid tag AND address inside [cap_base, cap_limit)
(assert (= access_permitted (and cap_tag
                                 (bvule cap_base access_addr)
                                 (bvult access_addr cap_limit))))

; Attacker goal: permitted access strictly outside parent allocation [root_base, root_limit)
(assert access_permitted)
(assert (or (bvult access_addr root_base) (bvuge access_addr root_limit)))
(check-sat)
(pop)

; ============================================================================
; Query 2: PAC-Only Residual Data-Only Attack Witness -> SAT
; ============================================================================
(echo "=== Query 2: PAC-Only Residual Data-Only Corruption Witness ===")
(push)
(declare-const pac_enabled Bool)
(declare-const cheri_enabled Bool)
(declare-const code_ptr_modified Bool)
(declare-const cred_data_corrupted Bool)
(declare-const pac_auth_passed Bool)
(declare-const oob_write_addr (_ BitVec 32))
(declare-const buf_limit (_ BitVec 32))
(declare-const cred_addr (_ BitVec 32))

(assert pac_enabled)
(assert (not cheri_enabled))
; Buffer ends at 0x1000, adjacent kernel cred struct sits at 0x1010
(assert (= buf_limit #x00001000))
(assert (= cred_addr #x00001010))
; PAC catches modified signed code pointers, NOT unmodified code pointers + OOB data writes
(assert (= pac_auth_passed (not code_ptr_modified)))
; Without hardware bounds (CHERI), linear OOB write reaches cred_addr
(assert (= cred_data_corrupted (and (not cheri_enabled)
                                    (bvuge oob_write_addr buf_limit)
                                    (= oob_write_addr cred_addr))))
; Attacker succeeds: passes PAC authentication AND corrupts adjacent kernel credential data
(assert (and pac_auth_passed cred_data_corrupted))
(check-sat)
(get-value (pac_enabled cheri_enabled code_ptr_modified pac_auth_passed oob_write_addr cred_data_corrupted))
(pop)

; ============================================================================
; Query 3: ARM MTE 4-Bit Probabilistic Tag Collision Witness -> SAT
; ============================================================================
(echo "=== Query 3: ARM MTE 4-Bit Allocation Tag Collision Witness ===")
(push)
(declare-const granule_tag (_ BitVec 4))
(declare-const attacker_ptr_tag (_ BitVec 4))
(declare-const uaf_access_addr (_ BitVec 32))
(declare-const reallocated_addr (_ BitVec 32))
(declare-const mte_check_passed Bool)

; Reallocated object receives a fresh 4-bit tag (e.g., 0xA), dangling ptr guesses/collides
(assert (= granule_tag #xa))
(assert (= uaf_access_addr reallocated_addr))
(assert (= reallocated_addr #x00002000))
(assert (= mte_check_passed (= attacker_ptr_tag granule_tag)))
(assert mte_check_passed)
(check-sat)
(get-value (granule_tag attacker_ptr_tag mte_check_passed))
(pop)

; ============================================================================
; Query 4: CHERI + Cornucopia Revocation Temporal UAF -> UNSAT
; ============================================================================
(echo "=== Query 4: CHERI + Cornucopia Sweep Temporal UAF Attempt ===")
(push)
(declare-const freed_addr (_ BitVec 32))
(declare-const dangling_base (_ BitVec 32))
(declare-const dangling_limit (_ BitVec 32))
(declare-const overlaps_revoked Bool)
(declare-const tag_after_sweep Bool)
(declare-const uaf_access_ok Bool)

; Dangling capability previously spanned freed_addr
(assert (and (bvule dangling_base freed_addr) (bvult freed_addr dangling_limit)))
(assert (= overlaps_revoked (and (bvule dangling_base freed_addr) (bvult freed_addr dangling_limit))))
; Cornucopia sweep clears tag on every capability overlapping any revoked address
(assert (=> overlaps_revoked (not tag_after_sweep)))
; Hardware requires valid tag for any dereference
(assert (= uaf_access_ok (and tag_after_sweep
                              (bvule dangling_base freed_addr)
                              (bvult freed_addr dangling_limit))))
(assert uaf_access_ok)
(check-sat)
(pop)
