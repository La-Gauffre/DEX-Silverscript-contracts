// ============================================================
// KaspaExecutionSecurity — properties tied to the Kaspa / SilverScript
// execution model
//
//   * Covenant entrypoint arguments live in the signature script. The user
//     signatures (SIGHASH_ALL) commit to the outputs, so a relayer cannot
//     change WHO gets WHAT; but the arguments themselves must be bound to
//     the outputs by the contracts. KX1 mutates every integer argument of
//     DexSwap.swap and checks that no mutation is accepted except the ones
//     that cannot change anything.
//   * Token UTXOs need their owner's signature (KX2).
//   * Covenant and vault dust cannot be skimmed (KX3–KX5).
//   * A transaction built on a stale pool state is refused (KX6).
//   * Every covenant exposes only the intended entrypoints (KX7).
// ============================================================

#[path = "dex.rs"]
mod dex;
use dex::*;

const IN_A: i64 = 1_000_000_000;

fn honest(o: SwapOpts) -> Built {
    let p = seeded_pool();
    let y = max_out(p.reserve_a, p.reserve_b, IN_A);
    swap_tx(p, IN_A, -y, o)
}

#[test]
fn kx1_sigscript_argument_mutation_fuzz() {
    // Indices of the integer arguments of DexSwap.swap (see SwapOpts::tamper).
    let names = [
        (2, "next_reserve_a"),
        (3, "next_reserve_b"),
        (4, "vault_a_out"),
        (5, "vault_b_out"),
        (6, "treasury_out"),
        (7, "treasury_in"),
        (8, "treasury_paid"),
        (9, "a_prefix_len"),
        (10, "a_suffix_len"),
        (11, "b_prefix_len"),
        (12, "b_suffix_len"),
    ];
    let deltas = [-1000i64, -2, -1, 1, 2, 1000];
    let mut runs = 0;
    let mut unexpected = vec![];
    for mode in [Treasury::New, Treasury::Borrow(777)] {
        assert_ok(&honest(SwapOpts { treasury: mode, ..Default::default() }), "KX1 honest baseline");
        for (i, name) in names {
            for d in deltas {
                runs += 1;
                let b = honest(SwapOpts { treasury: mode, tamper: Some((i, d)), ..Default::default() });
                if b.verify_all().is_ok() {
                    // Only harmless: in "new UTXO" mode any negative
                    // treasury_in means "new UTXO" — same outputs, same effect.
                    let harmless = mode == Treasury::New && i == 7 && d < 0;
                    if !harmless {
                        unexpected.push(format!("{mode:?} {name} {d:+}"));
                    }
                }
            }
        }
    }
    assert!(unexpected.is_empty(), "accepted argument mutations: {unexpected:?}");
    println!("✓ KX1: {runs} mutated DexSwap transactions — every mutation refused except negative treasury_in in new-UTXO mode (no effect)");
}

#[test]
fn kx2_trader_tokens_signed_by_someone_else() {
    let b = honest(SwapOpts { foreign_signer: true, ..Default::default() });
    let failing = failing_inputs(&b);
    assert!(!failing.is_empty(), "KX2 must be refused");
    assert!(b.run(IN_AMM).is_ok() && b.run(IN_SWAP).is_ok(), "the refusal must come from the token");
    println!("✓ KX2: spending a victim's token UTXO with another key → refused by the token (inputs {failing:?})");
}

#[test]
fn kx3_amm_dust_cannot_be_skimmed() {
    let b = honest(SwapOpts { amm_out_value: Some(DUST - 1), ..Default::default() });
    assert_rejected_only_by(&b, IN_AMM, "KX3");
    println!("✓ KX3: AMM continuation with 1 sompi less → refused by DexAmm");
}

#[test]
fn kx4_module_dust_cannot_be_skimmed() {
    let b = honest(SwapOpts { module_out_value: Some(DUST - 1), ..Default::default() });
    assert_rejected_only_by(&b, IN_SWAP, "KX4");
    println!("✓ KX4: DexSwap continuation with 1 sompi less → refused by DexSwap");
}

#[test]
fn kx5_vault_dust_cannot_be_skimmed() {
    let b = honest(SwapOpts { vault_a_out_value: Some(DUST - 1), ..Default::default() });
    assert_rejected_only_by(&b, IN_SWAP, "KX5");
    println!("✓ KX5: vault A continuation with 1 sompi less → refused by DexSwap");
}

#[test]
fn kx6_stale_pool_state() {
    // The AMM state is from BEFORE a previous swap (reserve_a = A), but the
    // vault on chain already holds A + x (after that swap). A transaction
    // built on the stale state is refused: the vault balance is pinned.
    let p = seeded_pool();
    let previous_swap = 300_000_000;
    let b = honest(SwapOpts { fake_vault_a_amount: Some(p.reserve_a + previous_swap), ..Default::default() });
    assert_rejected_only_by(&b, IN_SWAP, "KX6");
    println!("✓ KX6: swap built on a stale pool state (vault already moved) → refused by DexSwap");
}

#[test]
fn kx7_only_intended_entrypoints_exist() {
    // Attack surface: the compiled artifacts expose exactly these public
    // entrypoints, and nothing else (no admin, pause, rescue or upgrade).
    let d = dex();
    let entries = |t: &Tmpl| -> Vec<String> {
        let mut v: Vec<String> = contract(&t.artifact).entries.keys().cloned().collect();
        v.sort();
        v
    };
    let expect = |t: &Tmpl, names: &[&str]| {
        let mut want: Vec<String> = names.iter().map(|n| format!("__covenant_entrypoint_auth_{n}")).collect();
        want.sort();
        assert_eq!(entries(t), want);
    };
    expect(&d.amm, &["delegate", "init"]);
    expect(&d.swap, &["swap"]);
    expect(&d.deposit, &["deposit"]);
    expect(&d.withdraw, &["withdraw"]);
    expect(&d.wkas, &["exchange", "init"]);
    println!("✓ KX7: entrypoints — DexAmm {{init, delegate}}, DexSwap {{swap}}, DexDeposit {{deposit}}, DexWithdraw {{withdraw}}, WrappedKaspa {{init, exchange}}; no privileged function");
}
