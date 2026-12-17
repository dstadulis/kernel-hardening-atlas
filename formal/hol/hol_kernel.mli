(* SPDX-License-Identifier: Apache-2.0 *)
(* Kernel Hardening Atlas: LCF-Style Higher-Order Logic (HOL) Trusted Kernel Interface
   Modeled on Milner/Gordon/Harrison (HOL Light): the `thm` type is strictly abstract
   so theorems can ONLY be constructed by the 10 primitive HOL inference rules and
   conservative definitional extension `new_basic_definition`. Zero `Obj.magic`,
   zero arbitrary axioms. *)

type hol_type =
  | Tyvar of string
  | Tyapp of string * hol_type list

type term

(** Abstract theorem type: can ONLY be produced by trusted kernel rules. *)
type thm

exception Hol_error of string

(* Built-in primitive types and constructors *)
val bool_ty : hol_type
val mk_fun_ty : hol_type -> hol_type -> hol_type
val mk_type : string * hol_type list -> hol_type
val dest_type : hol_type -> string * hol_type list
val type_subst : (hol_type * hol_type) list -> hol_type -> hol_type
val tyvars : hol_type -> hol_type list

(* Signature management *)
val new_type : string * int -> unit
val get_type_arity : string -> int
val new_constant : string * hol_type -> unit
val get_const_type : string -> hol_type
val constants : unit -> (string * hol_type) list

(* Well-typed term constructors and destructors *)
val mk_var : string * hol_type -> term
val mk_const : string * (hol_type * hol_type) list -> term
val mk_comb : term * term -> term
val mk_abs : term * term -> term
val mk_eq : term * term -> term

val dest_var : term -> string * hol_type
val dest_const : term -> string * hol_type
val dest_comb : term -> term * term
val dest_abs : term -> term * term
val is_var : term -> bool
val is_const : term -> bool
val is_comb : term -> bool
val is_abs : term -> bool

val type_of : term -> hol_type
val frees : term -> term list
val vfree_in : term -> term -> bool
val aconv : term -> term -> bool
val vsubst : (term * term) list -> term -> term
val inst_term : (hol_type * hol_type) list -> term -> term
val string_of_type : hol_type -> string
val string_of_term : term -> string

(* Theorem destructors *)
val dest_thm : thm -> term list * term
val hyp : thm -> term list
val concl : thm -> term
val string_of_thm : thm -> string

(* The 10 Primitive HOL Inference Rules (Milner / Harrison HOL Light core) *)

(** REFL:  |- t = t *)
val refl : term -> thm

(** TRANS:  A1 |- s = t , A2 |- t = u  ==>  A1 U A2 |- s = u *)
val trans : thm -> thm -> thm

(** MK_COMB:  A1 |- f = g , A2 |- x = y  ==>  A1 U A2 |- f x = g y *)
val mk_comb_rule : thm -> thm -> thm

(** ABS:  x not free in A, A |- s = t  ==>  A |- (\x. s) = (\x. t) *)
val abs_rule : term -> thm -> thm

(** BETA:  |- (\x. t) x = t *)
val beta : term -> thm

(** ASSUME:  p : bool  ==>  p |- p *)
val assume : term -> thm

(** EQ_MP:  A1 |- p = q , A2 |- p  ==>  A1 U A2 |- q *)
val eq_mp : thm -> thm -> thm

(** DEDUCT_ANTISYM_RULE:  A1 |- p , A2 |- q  ==>  (A1 \ {q}) U (A2 \ {p}) |- p = q *)
val deduct_antisym_rule : thm -> thm -> thm

(** INST_TYPE:  instantiate type variables across hypotheses and conclusion *)
val inst_type : (hol_type * hol_type) list -> thm -> thm

(** INST:  capture-avoiding term-variable instantiation across hypotheses and conclusion *)
val inst : (term * term) list -> thm -> thm

(** Conservative definitional extension: given `c = rhs` where `c` is a fresh variable
    name, `rhs` has no free variables, and every type variable in `rhs` occurs in
    `type_of c`, registers constant `c` and returns `|- c = rhs`. *)
val new_basic_definition : term -> thm

(** Kernel telemetry: number of primitive inferences executed in this session. *)
val inference_count : unit -> int
