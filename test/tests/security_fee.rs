// ============================================================
// FeeSecurity — adversarial tests on the swap fees
//
// Fees of a swap (DexSwap), both on the incoming token x (Δx):
//   * LP fee 0.5 %, kept in x's reserve;
//   * treasury fee 0.3 % on top, paid in x to the treasury KCC20 owner
//     (new UTXO, or borrowed receive into an existing treasury UTXO).
//
// Every test tries to AVOID or REDUCE a fee. A test passes when the attempt
// is refused by the intended contract (or, for the controls, when the honest
// transaction is accepted).
//
// FS2 is the proof-of-concept of finding F1 (MEDIUM): it asserts the SECURE
// behaviour. It failed on the original contracts and passes since the fix
// (treasury output bound to the pool's own vault output); it stays as a
// regression test.
// ============================================================

#[path = "dex.rs"]
mod dex;
use dex::*;

use kaspa_consensus_core::Hash;

const IN_A: i64 = 1_000_000_000;

// ══════════════════════════════════════════════════════════════
// Two pools in one transaction: pool 1 (A, B) and pool 2 (A, C)
// ══════════════════════════════════════════════════════════════

const TOKEN_C: Hash = Hash::from_bytes(*b"TOKEN_C_TOKEN_C_TOKEN_C_TOKEN_C_");
const AMM2: Hash = Hash::from_bytes(*b"AMM2_AMM2_AMM2_AMM2_AMM2_AMM2_AM");
const SWAP2: Hash = Hash::from_bytes(*b"SWAP2_SWAP2_SWAP2_SWAP2_SWAP2_SW");
const DEP2: Hash = Hash::from_bytes(*b"DEP2_DEP2_DEP2_DEP2_DEP2_DEP2_DE");
const WD2: Hash = Hash::from_bytes(*b"WD2_WD2_WD2_WD2_WD2_WD2_WD2_WD2_");
const LP2: Hash = Hash::from_bytes(*b"LP2_LP2_LP2_LP2_LP2_LP2_LP2_LP2_");

/// Token A uses the KaspaRocket type (10 outputs): paying two separate
/// treasury outputs needs 4 outputs of A, more than the 2/3 type allows.
const KA: TokKind = TokKind::Kr;

fn pool1() -> Pool {
    Pool { cfg: Config { token_a_hash: KA.tmpl().hash, ..Config::linked() }, ..seeded_pool() }
}

fn pool2() -> Pool {
    Pool {
        cfg: Config {
            token_a_hash: KA.tmpl().hash,
            token_b_id: TOKEN_C,
            lp_token_id: LP2,
            swap_id: SWAP2,
            deposit_id: DEP2,
            withdraw_id: WD2,
            ..Config::linked()
        },
        ..seeded_pool()
    }
}

/// How the two pools pay the treasury.
#[derive(Clone, Copy)]
enum TwoPoolTreasury {
    /// One output per pool (fee 1 + fee 2): the intended behaviour.
    Separate,
    /// ONE output, referenced by BOTH pools, holding `amount`.
    Shared(i64),
}

/// A → B in pool 1 (x1) and A → C in pool 2 (x2), in a single transaction.
pub fn two_pool_swap(x1: i64, x2: i64, t: TwoPoolTreasury) -> Built {
    let d = dex();
    let user = wallet();
    let (p1, p2) = (pool1(), pool2());
    let (y1, y2) = (max_out(p1.reserve_a, p1.reserve_b, x1), max_out(p2.reserve_a, p2.reserve_b, x2));
    let (f1, f2) = (treasury_fee(x1), treasury_fee(x2));
    let n1 = p1.with(p1.reserve_a + x1, p1.reserve_b - y1, p1.lp_vault, p1.lp_supply);
    let n2 = p2.with(p2.reserve_a + x2, p2.reserve_b - y2, p2.lp_vault, p2.lp_supply);

    // ── Outputs ──
    let mut outputs = vec![
        Out::Cov { bytecode: n1.amm_bytecode(), cov: AMM_ID, auth: 0, value: DUST },
        Out::Cov { bytecode: module_bytecode(&d.swap, AMM_ID), cov: SWAP_ID, auth: 1, value: DUST },
        Out::Cov { bytecode: n2.amm_bytecode(), cov: AMM2, auth: 2, value: DUST },
        Out::Cov { bytecode: module_bytecode(&d.swap, AMM2), cov: SWAP2, auth: 3, value: DUST },
    ];
    // Token-A outputs. Each treasury output sits right after its pool's
    // vault continuation (the layout required since the F1 fix):
    //   Separate : 4 vault A1', 5 treasury 1, 6 vault A2', 7 treasury 2
    //   Shared   : 4 vault A1', 5 treasury,   6 vault A2'  (both point at 5)
    let (va1_out, va2_out, t1_out, t2_out, p1_paid, p2_paid, total_paid) = match t {
        TwoPoolTreasury::Separate => {
            outputs.push(Out::Token { state: Kcc20::vault(n1.reserve_a).of(KA), token: TOKEN_A });
            outputs.push(Out::Token { state: Kcc20::p2pk(&TREASURY_OWNER, f1).of(KA), token: TOKEN_A });
            outputs.push(Out::Token { state: Kcc20::owned_by(AMM2, n2.reserve_a).of(KA), token: TOKEN_A });
            outputs.push(Out::Token { state: Kcc20::p2pk(&TREASURY_OWNER, f2).of(KA), token: TOKEN_A });
            (4, 6, 5, 7, f1, f2, f1 + f2)
        }
        TwoPoolTreasury::Shared(amount) => {
            outputs.push(Out::Token { state: Kcc20::vault(n1.reserve_a).of(KA), token: TOKEN_A });
            outputs.push(Out::Token { state: Kcc20::p2pk(&TREASURY_OWNER, amount).of(KA), token: TOKEN_A });
            outputs.push(Out::Token { state: Kcc20::owned_by(AMM2, n2.reserve_a).of(KA), token: TOKEN_A });
            (4, 6, 5, 5, amount, amount, amount)
        }
    };
    let vb1_out = outputs.len() as i64;
    outputs.push(Out::Token { state: Kcc20::vault(n1.reserve_b), token: TOKEN_B });
    outputs.push(Out::Token { state: Kcc20::p2pk(&user.pk, y1), token: TOKEN_B });
    let vc2_out = outputs.len() as i64;
    outputs.push(Out::Token { state: Kcc20::owned_by(AMM2, n2.reserve_b), token: TOKEN_C });
    outputs.push(Out::Token { state: Kcc20::p2pk(&user.pk, y2), token: TOKEN_C });

    // ── Inputs ──
    let swap_args = |amm: Hash, cfg: Config, n: Pool, va: i64, vb: i64, t_out: i64, paid: i64| {
        let mut a = vec![
            V::Array(vec![module_state_for(amm)]),
            cfg.value(),
            V::Int(n.reserve_a),
            V::Int(n.reserve_b),
            V::Int(va),
            V::Int(vb),
            V::Int(t_out),
            V::Int(-1),
            V::Int(paid),
        ];
        a.extend(token_lens(&cfg));
        a
    };
    let (amm1, amm2) = (p1.amm_bytecode(), p2.amm_bytecode());
    let (sw1, sw2) = (module_bytecode(&d.swap, AMM_ID), module_bytecode(&d.swap, AMM2));
    let inputs = vec![
        In::Cov {
            bytecode: amm1.clone(),
            cov: AMM_ID,
            value: DUST,
            sigscript: delegate_sigscript(&amm1, &n1, &p1.cfg, 1, &d.swap),
        },
        In::Cov {
            bytecode: sw1.clone(),
            cov: SWAP_ID,
            value: DUST,
            sigscript: d.swap.decl_sigscript("swap", swap_args(AMM_ID, p1.cfg, n1, va1_out, vb1_out, t1_out, p1_paid), &sw1),
        },
        In::Cov {
            bytecode: amm2.clone(),
            cov: AMM2,
            value: DUST,
            sigscript: delegate_sigscript(&amm2, &n2, &p2.cfg, 3, &d.swap),
        },
        In::Cov {
            bytecode: sw2.clone(),
            cov: SWAP2,
            value: DUST,
            sigscript: d.swap.decl_sigscript("swap", swap_args(AMM2, p2.cfg, n2, va2_out, vc2_out, t2_out, p2_paid), &sw2),
        },
        In::Vault { state: Kcc20::vault(p1.reserve_a).of(KA), token: TOKEN_A },
        In::Vault { state: Kcc20::owned_by(AMM2, p2.reserve_a).of(KA), token: TOKEN_A },
        In::Signed { state: Kcc20::p2pk(&user.pk, x1 + x2 + total_paid).of(KA), token: TOKEN_A, kp: user.kp },
        In::Vault { state: Kcc20::vault(p1.reserve_b), token: TOKEN_B },
        In::Vault { state: Kcc20::owned_by(AMM2, p2.reserve_b), token: TOKEN_C },
        In::Wallet { value: 1_000_000 },
    ];
    build(inputs, outputs)
}

#[test]
fn fs1_two_pools_separate_treasury_outputs_accepted() {
    // Control: two independent swaps of the same incoming token, each paying
    // its own treasury output.
    let (x1, x2) = (IN_A, IN_A / 2);
    assert_ok(&two_pool_swap(x1, x2, TwoPoolTreasury::Separate), "FS1 two pools, separate fees");
    println!("✓ FS1: two pools in one tx, each pays its own treasury fee ({} + {} A) → accepted", treasury_fee(x1), treasury_fee(x2));
}

#[test]
fn fs2_vuln_f1_two_pools_share_one_treasury_output() {
    // FINDING F1 (MEDIUM, fixed). Two pools receive the same token A in one
    // transaction and BOTH reference the same treasury output, which only
    // holds max(fee1, fee2). Secure behaviour: refused (pool 2's treasury
    // output must be right after pool 2's own vault).
    let (x1, x2) = (IN_A, IN_A / 2);
    let paid = treasury_fee(x1).max(treasury_fee(x2));
    let b = two_pool_swap(x1, x2, TwoPoolTreasury::Shared(paid));
    let failing = failing_inputs(&b);
    assert!(
        !failing.is_empty(),
        "F1 CONFIRMED: two pools paid {paid} A to the treasury instead of {} A (one output shared by both pools)",
        treasury_fee(x1) + treasury_fee(x2)
    );
    println!("✓ FS2: shared treasury output refused by inputs {failing:?}");
}

// ══════════════════════════════════════════════════════════════
// Single-pool fee attacks
// ══════════════════════════════════════════════════════════════

fn a_to_b(o: SwapOpts) -> Built {
    let p = seeded_pool();
    let y = max_out(p.reserve_a, p.reserve_b, IN_A);
    swap_tx(p, IN_A, -y, o)
}

#[test]
fn fs3_fee_computed_on_a_smaller_base() {
    // Fee paid on half the incoming amount (e.g. on the net amount, or on
    // the output side): refused.
    let b = a_to_b(SwapOpts { treasury_paid: Some(treasury_fee(IN_A / 2)), ..Default::default() });
    assert_rejected_only_by(&b, IN_SWAP, "FS3 fee on smaller base");
    println!("✓ FS3: treasury fee computed on half of Δx → refused by DexSwap");
}

#[test]
fn fs4_treasury_out_points_to_the_vault() {
    // treasury_out = index of the vault A continuation (2) instead of the
    // treasury output (3).
    let b = a_to_b(SwapOpts { tamper: Some((6, -1)), ..Default::default() });
    assert!(!failing_inputs(&b).is_empty(), "FS4 must be refused");
    assert!(b.run(IN_SWAP).is_err(), "FS4: DexSwap must refuse");
    println!("✓ FS4: treasury_out pointing to the vault output → refused by DexSwap");
}

#[test]
fn fs5_treasury_out_points_to_the_trader_output() {
    // The trader's own B output is presented as the treasury output.
    let p = seeded_pool();
    let y = max_out(p.reserve_a, p.reserve_b, IN_A);
    // outputs: 0 AMM', 1 Swap', 2 vault A', 3 treasury, 4 vault B', 5 trader B
    let b = swap_tx(p, IN_A, -y, SwapOpts { tamper: Some((6, 2)), ..Default::default() });
    assert!(b.run(IN_SWAP).is_err(), "FS5: DexSwap must refuse");
    println!("✓ FS5: treasury_out pointing to the trader's own output → refused by DexSwap");
}

#[test]
fn fs6_borrow_mode_points_to_the_vault_input() {
    // Borrow mode, but treasury_in points to vault A (an AMM-owned UTXO)
    // instead of the treasury UTXO.
    let b = a_to_b(SwapOpts { treasury: Treasury::Borrow(777), tamper: Some((7, 1)), ..Default::default() });
    assert!(b.run(IN_SWAP).is_err(), "FS6: DexSwap must refuse");
    println!("✓ FS6: borrow mode with treasury_in = vault input → refused by DexSwap");
}

#[test]
fn fs7_borrow_presented_as_new_utxo() {
    // The treasury UTXO is borrowed (+fee), but the swap claims "new UTXO"
    // mode (treasury_in = -1): the borrowed successor is not a fresh
    // borrow-disabled UTXO of amount = fee.
    let p = seeded_pool();
    let y = max_out(p.reserve_a, p.reserve_b, IN_A);
    // In borrow mode the harness puts treasury_in = 2; set it to -1.
    let b = swap_tx(p, IN_A, -y, SwapOpts { treasury: Treasury::Borrow(777), tamper: Some((7, -3)), ..Default::default() });
    assert!(b.run(IN_SWAP).is_err(), "FS7: DexSwap must refuse");
    println!("✓ FS7: borrowed treasury UTXO declared as a new UTXO → refused by DexSwap");
}

#[test]
fn fs8_splitting_never_lowers_the_fee() {
    // One swap of Δ versus five sequential swaps of Δ/5 (each validated on
    // the VM). Rounding up makes the split version pay at least as much.
    let mut p = seeded_pool();
    let one = treasury_fee(IN_A);
    let mut split_total = 0;
    for _ in 0..5 {
        let x = IN_A / 5;
        let y = max_out(p.reserve_a, p.reserve_b, x);
        assert_ok(&swap_tx(p, x, -y, SwapOpts::default()), "FS8 split swap");
        split_total += treasury_fee(x);
        p = p.with(p.reserve_a + x, p.reserve_b - y, p.lp_vault, p.lp_supply);
    }
    assert!(split_total >= one, "split fees {split_total} < single fee {one}");
    println!("✓ FS8: 5 swaps of Δ/5 pay {split_total} A ≥ one swap of Δ pays {one} A");
}

#[test]
fn fs9_dust_swaps_always_pay() {
    // Swaps of 1..=50 units each pay at least 1 unit (no zero-fee swap).
    let p = seeded_pool();
    for x in [1i64, 2, 3, 33, 50] {
        assert!(treasury_fee(x) >= 1);
        let b = swap_tx(p, x, 0, SwapOpts { treasury_paid: Some(0), ..Default::default() });
        assert!(b.run(IN_SWAP).is_err(), "swap of {x} with a zero treasury fee must be refused");
    }
    println!("✓ FS9: swaps of 1, 2, 3, 33, 50 units with a zero treasury fee → refused");
}

#[test]
fn fs10_lp_fee_cannot_be_skipped_with_treasury_overpayment() {
    // Overpaying the treasury does not replace the LP fee: output computed
    // without the LP fee is refused even with a large treasury payment.
    let p = seeded_pool();
    let (x, y) = (p.reserve_a as i128, p.reserve_b as i128);
    let y_no_lp_fee = (y - ceil_div(x * y, x + IN_A as i128)) as i64;
    let b = swap_tx(p, IN_A, -y_no_lp_fee, SwapOpts { treasury_paid: Some(treasury_fee(IN_A) * 10), ..Default::default() });
    assert_rejected_only_by(&b, IN_SWAP, "FS10 LP fee skipped");
    println!("✓ FS10: skipping the LP fee while overpaying the treasury → refused by DexSwap");
}
