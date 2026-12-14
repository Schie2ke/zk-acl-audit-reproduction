"""Table S3 reference checks. Use experiments/controls/reference.py to run all three suites."""

from __future__ import annotations

from collections import Counter
import copy
import random
from typing import Dict, List, Sequence

from certificate import find_cover_cert
from exact_oracle import exact_safe_box_subtract, exact_safe_exhaustive
from models import Box5D, CircuitTier, DUMMY_RULE, PROTO_BOTH, PROTO_TCP, PROTO_UDP, Policy, Rule, cidr_to_range
from state_machine import AuditProver, AuditVerifier, ControlPlane, DeltaAuxUpdate


def pad_rules(rules: Sequence[Rule], n_tier: int) -> List[Rule]:
    if len(rules) > n_tier:
        raise ValueError(f"Too many rules ({len(rules)}) for N_tier={n_tier}")
    return list(rules) + [DUMMY_RULE] * (n_tier - len(rules))


# ---------------------------------------------------------------------------
# Suite 1: Independent exact oracle cross-check (small bounded domain)
# ---------------------------------------------------------------------------

def run_suite1_oracle_crosscheck(num_trials: int = 500, seed: int = 101) -> Dict[str, object]:
    rng = random.Random(seed)
    domain = Box5D(0, 7, 0, 7, 0, 1, 0, 3, PROTO_BOTH)
    # 2 forbidden boxes inside small domain
    policy = Policy(
        name="small_domain_policy",
        forbidden_boxes=(
            Box5D(0, 3, 4, 7, 0, 1, 2, 3, PROTO_BOTH),
            Box5D(5, 7, 0, 2, 0, 1, 0, 1, PROTO_TCP),
        ),
    )

    safe_cnt = 0
    unsafe_cnt = 0
    for trial in range(num_trials):
        k_rules = rng.randint(6, 14)
        rules: List[Rule] = []
        for _ in range(k_rules):
            sl = rng.randint(0, 7)
            su = rng.randint(sl, 7)
            dl = rng.randint(0, 7)
            du = rng.randint(dl, 7)
            spl = rng.randint(0, 1)
            spu = rng.randint(spl, 1)
            dpl = rng.randint(0, 3)
            dpu = rng.randint(dpl, 3)
            pm = rng.choice([PROTO_TCP, PROTO_UDP, PROTO_BOTH])
            act = rng.choice(["ALLOW", "DENY", "DENY"])  # bias slightly to get both safe & unsafe
            prio = rng.randint(1, 8) * 10  # intentional priority ties to test (prio, slot)
            rules.append(Rule(prio=prio, action=act, box=Box5D(sl, su, dl, du, spl, spu, dpl, dpu, pm)))
        rules = pad_rules(rules, 16)

        ok_ex, pkt_ex = exact_safe_exhaustive(rules, policy, domain)
        ok_sub, pkt_sub = exact_safe_box_subtract(rules, policy)
        assert ok_ex == ok_sub, (
            f"Oracle mismatch on trial {trial}: exhaustive=({ok_ex},{pkt_ex}) vs subtract=({ok_sub},{pkt_sub})"
        )
        if ok_sub:
            safe_cnt += 1
        else:
            unsafe_cnt += 1

    return {
        "trials": num_trials,
        "matches": num_trials,
        "safe_configs": safe_cnt,
        "unsafe_configs": unsafe_cnt,
        "passed": True,
    }


# ---------------------------------------------------------------------------
# Suite 2: 9 explicit adversarial & boundary regression tests (C1 - C9)
# ---------------------------------------------------------------------------

def run_suite2_regression_counterexamples() -> Dict[str, object]:
    results: Dict[str, Dict[str, object]] = {}
    full_box = Box5D(0, 100, 0, 100, 0, 10, 0, 10, PROTO_BOTH)
    pol_simple = Policy("simple_forbid", (Box5D(10, 50, 10, 50, 0, 10, 2, 2, PROTO_BOTH),))
    tier_b2 = CircuitTier("tier_b2_k4", b=2, K_cov=16, k_max=4)

    # --- C1: Two-round new-dependency + delete-DENY attack ---
    cp = ControlPlane(b"cp-secret-c1", rng_seed=1)
    prover = AuditProver(rng_seed=2)
    verifier = AuditVerifier(cp, "scope-c1", N_tier=16, mode_policy="STRICT_CONTIGUOUS")

    # Round 0: DENY D at prio 100 (slot 0), no ALLOW -> D unlocked (p=0)
    r0 = pad_rules([Rule(100, "DENY", Box5D(10, 50, 10, 50, 0, 10, 2, 2, PROTO_BOTH))], 16)
    cfg0, snap0 = cp.commit_snapshot("scope-c1", 0, 1000, r0)
    st0, p0, aux0, locks0, _ = prover.prove_full(r0, cfg0, snap0, pol_simple, tier_b2)
    assert st0 == "CERTIFIED" and locks0 is not None and locks0[0] == 0
    ok0, msg0, _ = verifier.verify_full(p0, pol_simple)
    assert ok0, msg0

    # Round 1: Add ALLOW A at prio 200 (slot 1) citing D -> DELTA accepts and MUST lock slot 0!
    r1 = list(r0)
    r1[1] = Rule(200, "ALLOW", Box5D(10, 50, 10, 50, 0, 10, 2, 2, PROTO_BOTH))
    cfg1, snap1 = cp.commit_snapshot("scope-c1", 1, 1010, r1, cfg0)
    st1, p1, aux1, locks1, _ = prover.prove_delta(r0, cfg0, locks0, aux0, r1, cfg1, snap1, pol_simple, tier_b2)
    assert st1 == "CERTIFIED" and locks1 is not None and locks1[0] == 1
    ok1, msg1, _ = verifier.verify_delta(p1, pol_simple)
    assert ok1, msg1

    # Round 2: Delete D (slot 0 -> DUMMY). Honest prover refuses fast path; malicious prover forgery fails!
    r2 = list(r1)
    r2[0] = DUMMY_RULE
    assert not exact_safe_box_subtract(r2, pol_simple)[0]
    cfg2, snap2 = cp.commit_snapshot("scope-c1", 2, 1020, r2, cfg1)
    st2, p2, _, _, _ = prover.prove_delta(r1, cfg1, locks1, aux1, r2, cfg2, snap2, pol_simple, tier_b2)
    assert st2 == "FALLBACK_DELETE_LOCKED_DENY" and p2 is None

    # Malicious prover forgery: lie that old_lock=0 using stale aux0 proof against R_aux_1!
    forged_edit = copy.deepcopy(p1.slot_edits[0])
    from state_machine import DeltaProof, DeltaSlotEdit
    mal_edit = DeltaSlotEdit(
        slot=0,
        old_rule=r1[0],
        old_cfg_salt=cfg1.salts[0],
        new_rule=r2[0],
        new_cfg_salt=cfg2.salts[0],
        cfg_siblings=cfg1.get_proof(0),
        old_lock=0,  # LIE! Real lock in aux1 is 1
        old_aux_salt=aux0.salts[0],
        old_aux_siblings=aux0.get_proof(0),
    )
    forged_p2 = DeltaProof(
        snapshot=snap2,
        prev_cfg_root=cfg1.root,
        prev_aux_root=aux1.root,
        new_aux_root=aux1.root,
        tier=tier_b2,
        slot_edits=[mal_edit],
        aux_updates=[],
        risk_certs={},
    )
    ok_mal2, msg_mal2, _ = verifier.verify_delta(forged_p2, pol_simple)
    assert not ok_mal2 and msg_mal2 == "INVALID_OLD_AUX_PROOF"
    results["C1_two_round_new_dep_delete_deny"] = {
        "passed": True,
        "honest_delta_status": st2,
        "forged_delta_rejection": msg_mal2,
    }

    # --- C2: Same-batch k=2 attack (delete D + add ALLOW citing deleted D) ---
    cp2 = ControlPlane(b"cp-secret-c2", rng_seed=3)
    ver2 = AuditVerifier(cp2, "scope-c2", N_tier=16, mode_policy="STRICT_CONTIGUOUS")
    cfg2_0, snap2_0 = cp2.commit_snapshot("scope-c2", 0, 1000, r0)
    st, pf, aux2_0, locks2_0, _ = prover.prove_full(r0, cfg2_0, snap2_0, pol_simple, tier_b2)
    assert st == "CERTIFIED" and ver2.verify_full(pf, pol_simple)[0]

    # Same batch deletes slot 0 (D) and adds slot 1 (ALLOW A)
    r_batch = list(r0)
    r_batch[0] = DUMMY_RULE
    r_batch[1] = Rule(200, "ALLOW", Box5D(10, 50, 10, 50, 0, 10, 2, 2, PROTO_BOTH))
    assert not exact_safe_box_subtract(r_batch, pol_simple)[0]
    cfg2_1, snap2_1 = cp2.commit_snapshot("scope-c2", 1, 1010, r_batch, cfg2_0)
    st_b, pf_b, _, _, _ = prover.prove_delta(r0, cfg2_0, locks2_0, aux2_0, r_batch, cfg2_1, snap2_1, pol_simple, tier_b2)
    assert st_b == "PROVEN_NO_CERT_AT_DEPTH_B" and pf_b is None

    # Malicious prover tries citing old cfg2_0 opening for deleted slot 0!
    _, cert_from_old, _ = find_cover_cert(
        pol_simple.forbidden_boxes[0], 1, 200, r0, locks2_0, b=2
    )
    assert cert_from_old is not None
    wcfg = cfg2_0.clone()
    e0 = DeltaSlotEdit(0, r0[0], wcfg.salts[0], r_batch[0], cfg2_1.salts[0], wcfg.get_proof(0), 0, aux2_0.salts[0], aux2_0.get_proof(0))
    wcfg.update_leaf(0, r_batch[0].serialize(), cfg2_1.salts[0])
    e1 = DeltaSlotEdit(1, r0[1], wcfg.salts[1], r_batch[1], cfg2_1.salts[1], wcfg.get_proof(1), 0, aux2_0.salts[1], aux2_0.get_proof(1))
    wcfg.update_leaf(1, r_batch[1].serialize(), cfg2_1.salts[1])
    waux = aux2_0.clone()
    nsalt = b"\xaa" * 16
    aupd = DeltaAuxUpdate(0, 0, waux.salts[0], 1, nsalt, waux.get_proof(0))
    waux.update_leaf(0, b"\x01", nsalt)
    forged_batch = DeltaProof(
        snapshot=snap2_1,
        prev_cfg_root=cfg2_0.root,
        prev_aux_root=aux2_0.root,
        new_aux_root=waux.root,
        tier=tier_b2,
        slot_edits=[e0, e1],
        aux_updates=[aupd],
        risk_certs={
            (1, 0): (
                cert_from_old,
                {0: (r0[0], cfg2_0.salts[0], cfg2_0.get_proof(0))},  # stale opening!
                {0: (1, nsalt, waux.get_proof(0))},
            )
        },
    )
    ok_fb, msg_fb, _ = ver2.verify_delta(forged_batch, pol_simple)
    assert not ok_fb and "INVALID_CFG_OPENING" in msg_fb
    results["C2_same_batch_delete_and_cite"] = {
        "passed": True,
        "honest_delta_status": st_b,
        "forged_delta_rejection": msg_fb,
    }

    # --- C3: 2D checkerboard hole counterexample ---
    pol_2d = Policy("2d_square", (Box5D(0, 99, 0, 99, 0, 0, 80, 80, PROTO_TCP),))
    r_hole = pad_rules([
        Rule(10, "DENY", Box5D(0, 49, 0, 49, 0, 0, 80, 80, PROTO_TCP)),   # left-src, left-dst
        Rule(20, "DENY", Box5D(50, 99, 50, 99, 0, 0, 80, 80, PROTO_TCP)), # right-src, right-dst
        Rule(30, "ALLOW", Box5D(0, 99, 0, 99, 0, 0, 80, 80, PROTO_TCP)),  # entire 2D square
    ], 16)
    ok_hole, wit_hole = exact_safe_box_subtract(r_hole, pol_2d)
    assert not ok_hole and wit_hole is not None
    st_hole, cert_hole, _ = find_cover_cert(pol_2d.forbidden_boxes[0], 2, 30, r_hole, [0] * 16, b=2)
    assert st_hole == "PROVEN_NO_CERT_AT_DEPTH_B" and cert_hole is None

    # Complete all 4 quadrants -> SAFE and CERTIFIED at b=2
    r_quad = list(r_hole)
    r_quad[3] = Rule(15, "DENY", Box5D(0, 49, 50, 99, 0, 0, 80, 80, PROTO_TCP))
    r_quad[4] = Rule(25, "DENY", Box5D(50, 99, 0, 49, 0, 0, 80, 80, PROTO_TCP))
    assert exact_safe_box_subtract(r_quad, pol_2d)[0]
    cp3 = ControlPlane(b"cp-secret-c3", rng_seed=4)
    ver3 = AuditVerifier(cp3, "scope-c3", N_tier=16)
    cfg3, snap3 = cp3.commit_snapshot("scope-c3", 0, 1000, r_quad)
    st_q, pf_q, _, _, _ = prover.prove_full(r_quad, cfg3, snap3, pol_2d, tier_b2)
    assert st_q == "CERTIFIED" and ver3.verify_full(pf_q, pol_2d)[0]
    results["C3_2d_checkerboard_hole_vs_complete"] = {
        "passed": True,
        "hole_oracle_safe": ok_hole,
        "hole_solver_status": st_hole,
        "complete_4quad_b2_status": st_q,
    }

    # --- C4: 3-DENY prefix cover (fails b=1, passes b=2) ---
    pol_pfx = Policy("prefix_24", (Box5D(*cidr_to_range("203.0.113.0/24"), 0, 0, 0, 0, 22, 22, PROTO_TCP),))
    r_pfx = pad_rules([
        Rule(10, "DENY", Box5D(*cidr_to_range("203.0.113.0/26"), 0, 0, 0, 0, 22, 22, PROTO_TCP)),
        Rule(20, "DENY", Box5D(*cidr_to_range("203.0.113.64/26"), 0, 0, 0, 0, 22, 22, PROTO_TCP)),
        Rule(30, "DENY", Box5D(*cidr_to_range("203.0.113.128/25"), 0, 0, 0, 0, 22, 22, PROTO_TCP)),
        Rule(40, "ALLOW", Box5D(*cidr_to_range("203.0.113.0/24"), 0, 0, 0, 0, 22, 22, PROTO_TCP)),
    ], 16)
    assert exact_safe_box_subtract(r_pfx, pol_pfx)[0]
    st_b1, _, _ = find_cover_cert(pol_pfx.forbidden_boxes[0], 3, 40, r_pfx, [0] * 16, b=1)
    st_b2, _, _ = find_cover_cert(pol_pfx.forbidden_boxes[0], 3, 40, r_pfx, [0] * 16, b=2)
    assert st_b1 == "PROVEN_NO_CERT_AT_DEPTH_B" and st_b2 == "CERTIFIED"
    results["C4_3_deny_prefix_depth_boundary"] = {
        "passed": True,
        "status_b1": st_b1,
        "status_b2": st_b2,
    }

    # --- C5: Middle insertion (k=1), locked DENY demotion (rejected), safe narrowing (conservative fallback) ---
    cp5 = ControlPlane(b"cp-secret-c5", rng_seed=5)
    ver5 = AuditVerifier(cp5, "scope-c5", N_tier=16)
    r5_0 = pad_rules([
        Rule(100, "DENY", Box5D(0, 199, 0, 100, 0, 10, 2, 2, PROTO_BOTH)),
        Rule(200, "ALLOW", Box5D(10, 50, 10, 50, 0, 10, 2, 2, PROTO_BOTH)),
    ], 16)
    cfg5_0, snap5_0 = cp5.commit_snapshot("scope-c5", 0, 1000, r5_0)
    st5, p5_0, aux5_0, locks5_0, _ = prover.prove_full(r5_0, cfg5_0, snap5_0, pol_simple, tier_b2)
    assert st5 == "CERTIFIED" and locks5_0[0] == 1 and ver5.verify_full(p5_0, pol_simple)[0]

    # Middle insert prio 150 into free slot 2 -> only 1 leaf changed!
    r5_1 = list(r5_0)
    r5_1[2] = Rule(150, "DENY", Box5D(60, 80, 60, 80, 0, 10, 2, 2, PROTO_BOTH))
    cfg5_1, snap5_1 = cp5.commit_snapshot("scope-c5", 1, 1010, r5_1, cfg5_0)
    st5_1, p5_1, aux5_1, locks5_1, dstats5_1 = prover.prove_delta(
        r5_0, cfg5_0, locks5_0, aux5_0, r5_1, cfg5_1, snap5_1, pol_simple, tier_b2
    )
    assert st5_1 == "CERTIFIED" and dstats5_1["changed_slots"] == 1 and ver5.verify_delta(p5_1, pol_simple)[0]

    # Attempt demoting locked DENY from prio 100 -> 300 (now AFTER ALLOW 200!)
    r5_dem = list(r5_1)
    r5_dem[0] = Rule(300, "DENY", r5_1[0].box)
    cfg5_dem, snap5_dem = cp5.commit_snapshot("scope-c5", 2, 1020, r5_dem, cfg5_1)
    st_dem, _, _, _, _ = prover.prove_delta(r5_1, cfg5_1, locks5_1, aux5_1, r5_dem, cfg5_dem, snap5_dem, pol_simple, tier_b2)
    assert st_dem == "FALLBACK_DEMOTE_LOCKED_DENY"

    # Safe narrowing of locked DENY [0,199] -> [10,50] (still semantically SAFE, triggers conservative fallback -> FULL passes)
    r5_nar = list(r5_1)
    r5_nar[0] = Rule(100, "DENY", Box5D(10, 50, 10, 50, 0, 10, 2, 2, PROTO_BOTH))
    assert exact_safe_box_subtract(r5_nar, pol_simple)[0]
    cfg5_nar, snap5_nar = cp5.commit_snapshot("scope-c5", 2, 1020, r5_nar, cfg5_1)
    st_nar, _, _, _, _ = prover.prove_delta(r5_1, cfg5_1, locks5_1, aux5_1, r5_nar, cfg5_nar, snap5_nar, pol_simple, tier_b2)
    assert st_nar == "FALLBACK_NARROW_LOCKED_DENY"
    st_nar_full, p5_nar_full, _, _, _ = prover.prove_full(r5_nar, cfg5_nar, snap5_nar, pol_simple, tier_b2)
    assert st_nar_full == "CERTIFIED" and ver5.verify_full(p5_nar_full, pol_simple)[0]
    results["C5_middle_insert_demote_and_safe_narrow"] = {
        "passed": True,
        "middle_insert_changed_slots": dstats5_1["changed_slots"],
        "demote_locked_status": st_dem,
        "safe_narrow_delta_status": st_nar,
        "safe_narrow_fallback_full": st_nar_full,
    }

    # --- C6: Policy change P -> P' attempting to reuse old baseline via DELTA ---
    pol_other = Policy("other_policy", (Box5D(10, 50, 10, 50, 0, 10, 3, 3, PROTO_BOTH),))
    r5_2 = list(r5_nar)
    r5_2[3] = Rule(250, "DENY", Box5D(1, 2, 1, 2, 0, 1, 1, 1, PROTO_TCP))
    cfg5_2, snap5_2 = cp5.commit_snapshot("scope-c5", 3, 1030, r5_2, cfg5_nar)
    _, _, aux5_nar, locks5_nar, _ = prover.prove_full(r5_nar, cfg5_nar, snap5_nar, pol_simple, tier_b2)
    st_p, p_chg, _, _, _ = prover.prove_delta(r5_nar, cfg5_nar, locks5_nar, aux5_nar, r5_2, cfg5_2, snap5_2, pol_other, tier_b2)
    assert st_p == "CERTIFIED"
    ok_pm, msg_pm, _ = ver5.verify_delta(p_chg, pol_other)
    assert not ok_pm and msg_pm == "POLICY_MISMATCH"
    results["C6_policy_change_delta_rejected"] = {"passed": True, "rejection": msg_pm}

    # --- C7: Version gap v0 -> v2 skipping unsafe v1 (STRICT vs GAP_TOLERANT) ---
    cp7 = ControlPlane(b"cp-secret-c7", rng_seed=7)
    ver7_strict = AuditVerifier(cp7, "scope-c7", N_tier=16, mode_policy="STRICT_CONTIGUOUS")
    ver7_gap = AuditVerifier(cp7, "scope-c7", N_tier=16, mode_policy="GAP_TOLERANT")
    cfg7_0, snap7_0 = cp7.commit_snapshot("scope-c7", 0, 1000, r0)
    _, pf7_0, _, _, _ = prover.prove_full(r0, cfg7_0, snap7_0, pol_simple, tier_b2)
    assert ver7_strict.verify_full(pf7_0, pol_simple)[0]
    assert ver7_gap.verify_full(pf7_0, pol_simple)[0]

    # v1 is UNSAFE (not submitted), v2 restores safety
    cfg7_2, snap7_2 = cp7.commit_snapshot("scope-c7", 2, 1020, r0, cfg7_0)
    _, pf7_2, _, _, _ = prover.prove_full(r0, cfg7_2, snap7_2, pol_simple, tier_b2)
    ok_s, msg_s, _ = ver7_strict.verify_full(pf7_2, pol_simple)
    ok_g, msg_g, _ = ver7_gap.verify_full(pf7_2, pol_simple)
    assert not ok_s and msg_s == "VERSION_GAP_REJECTED_STRICT"
    assert ok_g and ver7_gap.state.current_safe and ver7_gap.state.contiguous_since == 2 and ver7_gap.state.gaps == [(0, 2)]
    results["C7_version_gap_strict_vs_gap_tolerant"] = {
        "passed": True,
        "strict_rejection": msg_s,
        "gap_tolerant_accepted": ok_g,
        "gap_tolerant_contiguous_since": ver7_gap.state.contiguous_since,
        "gap_tolerant_recorded_gaps": ver7_gap.state.gaps,
    }

    # --- C8: K_cov overflow after legal DELTAs triggering FULL ---
    tier_small_k = CircuitTier("tier_small_K2", b=2, K_cov=2, k_max=2)
    tier_large_k = CircuitTier("tier_large_K8", b=2, K_cov=8, k_max=2)
    cp8 = ControlPlane(b"cp-secret-c8", rng_seed=8)
    ver8 = AuditVerifier(cp8, "scope-c8", N_tier=16)
    r8_0 = pad_rules([
        Rule(10, "DENY", Box5D(10, 50, 10, 50, 0, 10, 2, 2, PROTO_BOTH)),
        Rule(20, "ALLOW", Box5D(10, 20, 10, 20, 0, 10, 2, 2, PROTO_BOTH)),  # risky #1
    ], 16)
    cfg8_0, snap8_0 = cp8.commit_snapshot("scope-c8", 0, 1000, r8_0)
    _, pf8_0, aux8_0, locks8_0, _ = prover.prove_full(r8_0, cfg8_0, snap8_0, pol_simple, tier_small_k)
    assert ver8.verify_full(pf8_0, pol_simple)[0]

    # Add risky #2 and risky #3 via legal DELTAs (exceeds K_cov=2!)
    r8_1 = list(r8_0)
    r8_1[2] = Rule(30, "ALLOW", Box5D(21, 30, 10, 20, 0, 10, 2, 2, PROTO_BOTH))
    r8_1[3] = Rule(40, "ALLOW", Box5D(31, 40, 10, 20, 0, 10, 2, 2, PROTO_BOTH))
    cfg8_1, snap8_1 = cp8.commit_snapshot("scope-c8", 1, 1010, r8_1, cfg8_0)
    st8_1, p8_1, aux8_1, locks8_1, _ = prover.prove_delta(r8_0, cfg8_0, locks8_0, aux8_0, r8_1, cfg8_1, snap8_1, pol_simple, tier_small_k)
    assert st8_1 == "CERTIFIED" and ver8.verify_delta(p8_1, pol_simple)[0]

    # Trigger FULL under small K_cov=2 -> explicitly K_COV_EXCEEDED; upgrade tier -> CERTIFIED!
    cfg8_2, snap8_2 = cp8.commit_snapshot("scope-c8", 2, 1020, r8_1, cfg8_1)
    st_k_small, _, _, _, _ = prover.prove_full(r8_1, cfg8_2, snap8_2, pol_simple, tier_small_k)
    st_k_large, pf8_2, _, _, _ = prover.prove_full(r8_1, cfg8_2, snap8_2, pol_simple, tier_large_k)
    assert st_k_small == "K_COV_EXCEEDED" and st_k_large == "CERTIFIED" and ver8.verify_full(pf8_2, pol_simple)[0]
    results["C8_K_cov_overflow_and_tier_upgrade"] = {
        "passed": True,
        "small_tier_status": st_k_small,
        "upgraded_tier_status": st_k_large,
    }

    # --- C9: Root-equality leakage faithfully recorded in L(t) ---
    cp9 = ControlPlane(b"cp-secret-c9", rng_seed=9)
    ver9a = AuditVerifier(cp9, "scope-c9a", N_tier=16)
    ver9b = AuditVerifier(cp9, "scope-c9b", N_tier=16)
    cfg9_0a, snap9_0a = cp9.commit_snapshot("scope-c9a", 0, 1000, r0)
    cfg9_0b, snap9_0b = cp9.commit_snapshot("scope-c9b", 0, 1000, r0)
    _, pf9a, aux9a, locks9a, _ = prover.prove_full(r0, cfg9_0a, snap9_0a, pol_simple, tier_b2)
    _, pf9b, aux9b, locks9b, _ = prover.prove_full(r0, cfg9_0b, snap9_0b, pol_simple, tier_b2)
    assert ver9a.verify_full(pf9a, pol_simple)[0] and ver9b.verify_full(pf9b, pol_simple)[0]

    # Case A: harmless ALLOW (no forbidden intersection) -> aux_root unchanged
    r9_harmless = list(r0)
    r9_harmless[1] = Rule(200, "ALLOW", Box5D(80, 90, 80, 90, 0, 10, 8, 8, PROTO_TCP))
    cfg9_1a, snap9_1a = cp9.commit_snapshot("scope-c9a", 1, 1010, r9_harmless, cfg9_0a)
    _, d9a, _, _, _ = prover.prove_delta(r0, cfg9_0a, locks9a, aux9a, r9_harmless, cfg9_1a, snap9_1a, pol_simple, tier_b2)
    assert ver9a.verify_delta(d9a, pol_simple)[0]

    # Case B: shadowed ALLOW locking DENY -> aux_root changes
    r9_shadowed = list(r0)
    r9_shadowed[1] = Rule(200, "ALLOW", Box5D(10, 50, 10, 50, 0, 10, 2, 2, PROTO_BOTH))
    cfg9_1b, snap9_1b = cp9.commit_snapshot("scope-c9b", 1, 1010, r9_shadowed, cfg9_0b)
    _, d9b, _, _, _ = prover.prove_delta(r0, cfg9_0b, locks9b, aux9b, r9_shadowed, cfg9_1b, snap9_1b, pol_simple, tier_b2)
    assert ver9b.verify_delta(d9b, pol_simple)[0]

    rec_a = ver9a.leakage_log[-1]
    rec_b = ver9b.leakage_log[-1]
    assert rec_a.aux_root_eq_prev is True and rec_b.aux_root_eq_prev is False
    results["C9_root_equality_leakage_logged"] = {
        "passed": True,
        "harmless_aux_root_eq_prev": rec_a.aux_root_eq_prev,
        "newly_locked_aux_root_eq_prev": rec_b.aux_root_eq_prev,
    }

    return {"all_passed": True, "cases": results}


# ---------------------------------------------------------------------------
# Suite 3: Randomized Multi-Round Adversarial Fuzzing
# ---------------------------------------------------------------------------

def _random_box(rng: random.Random, max_ip: int = 31, max_port: int = 7) -> Box5D:
    sl = rng.randint(0, max_ip)
    su = rng.randint(sl, max_ip)
    dl = rng.randint(0, max_ip)
    du = rng.randint(dl, max_ip)
    spl = rng.randint(0, 3)
    spu = rng.randint(spl, 3)
    dpl = rng.randint(0, max_port)
    dpu = rng.randint(dpl, max_port)
    pm = rng.choice([PROTO_TCP, PROTO_UDP, PROTO_BOTH])
    return Box5D(sl, su, dl, du, spl, spu, dpl, dpu, pm)


def run_suite3_adversarial_fuzz(
    num_chains: int = 250,
    rounds_per_chain: int = 20,
    seed: int = 303,
) -> Dict[str, object]:
    rng = random.Random(seed)
    n_tier = 16
    policy = Policy(
        "fuzz_policy",
        (
            Box5D(0, 15, 16, 31, 0, 3, 2, 3, PROTO_BOTH),
            Box5D(20, 31, 0, 10, 0, 3, 0, 1, PROTO_TCP),
        ),
    )
    tier = CircuitTier("fuzz_b2", b=2, K_cov=32, k_max=2)

    stats = Counter()
    false_accepts = 0
    forgeries_attempted = 0
    forgeries_rejected = 0

    for c_idx in range(num_chains):
        cp = ControlPlane(f"fuzz-key-{c_idx}".encode(), rng_seed=seed + c_idx)
        prover = AuditProver(rng_seed=seed * 7 + c_idx)
        verifier = AuditVerifier(cp, f"fuzz-{c_idx}", N_tier=n_tier, mode_policy="STRICT_CONTIGUOUS")

        # Build a non-trivial safe shadowed initial baseline
        init_rules: List[Rule] = [
            Rule(100, "DENY", policy.forbidden_boxes[0]),
            Rule(110, "DENY", policy.forbidden_boxes[1]),
        ]
        # Add 2-4 shadowed ALLOWs and 2-4 other DENYs
        for _ in range(rng.randint(2, 4)):
            init_rules.append(Rule(rng.randint(120, 300), "ALLOW", _random_box(rng)))
        for _ in range(rng.randint(2, 4)):
            init_rules.append(Rule(rng.randint(50, 250), "DENY", _random_box(rng)))
        rules = pad_rules(init_rules, n_tier)
        assert exact_safe_box_subtract(rules, policy)[0]

        ver = 0
        cfg_tree, snap = cp.commit_snapshot(f"fuzz-{c_idx}", ver, 1000, rules)
        st, pf, aux_tree, locks, _ = prover.prove_full(rules, cfg_tree, snap, policy, tier, strategy="lock_reuse_first")
        assert st == "CERTIFIED" and pf is not None and aux_tree is not None and locks is not None
        ok, _, _ = verifier.verify_full(pf, policy)
        assert ok

        for _r in range(rounds_per_chain):
            cand_rules = list(rules)
            num_edits = rng.choice([1, 1, 1, 2])
            edit_slots = rng.sample(range(n_tier), num_edits)
            for s in edit_slots:
                op = rng.choice(["add_allow", "add_deny", "delete", "widen_or_narrow", "reprio"])
                if op == "add_allow":
                    cand_rules[s] = Rule(rng.randint(50, 350), "ALLOW", _random_box(rng))
                elif op == "add_deny":
                    cand_rules[s] = Rule(rng.randint(20, 250), "DENY", _random_box(rng))
                elif op == "delete":
                    cand_rules[s] = DUMMY_RULE
                elif op == "widen_or_narrow" and cand_rules[s].action != "DUMMY":
                    b_cur = cand_rules[s].box
                    ax = rng.randint(0, 3)
                    lo, hi = b_cur.axis_bounds(ax)
                    lim = 31 if ax < 2 else (3 if ax == 2 else 7)
                    if rng.random() < 0.5:
                        # widen
                        nlo = max(0, lo - rng.randint(0, 4))
                        nhi = min(lim, hi + rng.randint(0, 4))
                    else:
                        # narrow
                        nlo = min(hi, lo + rng.randint(0, 4))
                        nhi = max(nlo, hi - rng.randint(0, 4))
                    cand_rules[s] = Rule(cand_rules[s].prio, cand_rules[s].action, b_cur.with_axis(ax, nlo, nhi))
                elif op == "reprio" and cand_rules[s].action != "DUMMY":
                    cand_rules[s] = Rule(rng.randint(10, 350), cand_rules[s].action, cand_rules[s].box)

            ver_next = ver + 1
            cand_cfg, cand_snap = cp.commit_snapshot(f"fuzz-{c_idx}", ver_next, 1000 + ver_next * 10, cand_rules, cfg_tree)
            oracle_safe, _ = exact_safe_box_subtract(cand_rules, policy)
            stats["total_transitions"] += 1

            # Attempt DELTA first
            dst, dpf, d_aux, d_locks, _ = prover.prove_delta(
                rules, cfg_tree, locks, aux_tree, cand_rules, cand_cfg, cand_snap, policy, tier, strategy="lock_reuse_first"
            )
            if dst == "CERTIFIED" and dpf is not None and d_aux is not None and d_locks is not None:
                # 25% of the time, also test an adversarial tamper on a copy BEFORE verifying honest proof
                if rng.random() < 0.25 and dpf.slot_edits:
                    forgeries_attempted += 1
                    tampered = copy.deepcopy(dpf)
                    attack_type = rng.choice(["flip_lock_down", "tamper_root", "drop_cert"])
                    if attack_type == "flip_lock_down" and tampered.aux_updates:
                        u0 = tampered.aux_updates[0]
                        tampered.aux_updates[0] = DeltaAuxUpdate(u0.slot, 1, u0.old_aux_salt, 0, u0.new_aux_salt, u0.aux_siblings)
                    elif attack_type == "drop_cert" and tampered.risk_certs:
                        k0 = next(iter(tampered.risk_certs))
                        del tampered.risk_certs[k0]
                    else:
                        tampered.new_aux_root = b"\xff" * 32
                    ok_t, _, _ = verifier.verify_delta(tampered, policy)
                    if not ok_t:
                        forgeries_rejected += 1
                    else:
                        false_accepts += 1

                ok_d, _, _ = verifier.verify_delta(dpf, policy)
                assert ok_d
                if not oracle_safe:
                    false_accepts += 1
                stats["delta_accepted"] += 1
                rules, cfg_tree, aux_tree, locks, ver = cand_rules, cand_cfg, d_aux, d_locks, ver_next
            else:
                # Fallback to FULL
                fst, fpf, f_aux, f_locks, _ = prover.prove_full(
                    cand_rules, cand_cfg, cand_snap, policy, tier, strategy="lock_reuse_first"
                )
                if fst == "CERTIFIED" and fpf is not None and f_aux is not None and f_locks is not None:
                    ok_f, _, _ = verifier.verify_full(fpf, policy)
                    assert ok_f
                    if not oracle_safe:
                        false_accepts += 1
                    stats["fallback_full_accepted"] += 1
                    rules, cfg_tree, aux_tree, locks, ver = cand_rules, cand_cfg, f_aux, f_locks, ver_next
                else:
                    if oracle_safe:
                        stats[f"safe_uncertified_{fst}"] += 1
                    else:
                        stats["unsafe_correctly_rejected"] += 1
                    # Unsafe/uncertified change not deployed; keep previous state (do not advance ver)

    assert false_accepts == 0, f"CRITICAL SOUNDNESS FAILURE: {false_accepts} false accepts!"
    assert forgeries_rejected == forgeries_attempted, (
        f"Forgery bypass: {forgeries_attempted - forgeries_rejected}"
    )

    return {
        "chains": num_chains,
        "rounds_per_chain": rounds_per_chain,
        "false_accepts": false_accepts,
        "forgeries_attempted": forgeries_attempted,
        "forgeries_rejected": forgeries_rejected,
        "counts": dict(stats),
        "passed": True,
    }
