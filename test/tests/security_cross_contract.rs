// ============================================================
// CrossContractSecurity / TokenCompatibilitySecurity
//
// Interactions between pools, tokens and the Wrapped Kaspa bank:
//   * a pool's vaults cannot be taken in another pool's transaction;
//   * a malicious (non-conserving) KCC20 can only hurt the pool that lists
//     it — which is why token templates must be whitelisted;
//   * assets sent to a pool covenant OTHER than its three vaults are not
//     protected (finding F3, characterization);
//   * WKAS wrap and a DEX swap compose in one transaction.
// ============================================================

#[path = "dex.rs"]
mod dex;
use dex::*;

use kaspa_consensus_core::Hash;

const OTHER_AMM: Hash = Hash::from_bytes(*b"OTHER_AMM_OTHER_AMM_OTHER_AMM_OT");
const TOKEN_C: Hash = Hash::from_bytes(*b"TOKEN_C_TOKEN_C_TOKEN_C_TOKEN_C_");
const IN_A: i64 = 1_000_000_000;

fn honest_a_to_b(o: SwapOpts) -> Built {
    let p = seeded_pool();
    let y = max_out(p.reserve_a, p.reserve_b, IN_A);
    swap_tx(p, IN_A, -y, o)
}

// ══════════════════════════════════════════════════════════════
// Cross-pool isolation
// ══════════════════════════════════════════════════════════════

#[test]
fn cc1_cannot_take_another_pools_vault() {
    // Honest swap on pool 1, plus pool 2's vault A (owned by another AMM,
    // absent from the transaction) sent to the attacker.
    let victim_vault = Kcc20::owned_by(OTHER_AMM, 5_000_000_000);
    let b = honest_a_to_b(SwapOpts { steal: Some((TOKEN_A, victim_vault)), ..Default::default() });
    let failing = failing_inputs(&b);
    assert!(!failing.is_empty(), "CC1 must be refused");
    assert!(b.run(IN_AMM).is_ok() && b.run(IN_SWAP).is_ok(), "pool 1's own contracts accept; the refusal comes from pool 2's vault");
    println!("✓ CC1: pool 2's vault taken inside a pool 1 swap → refused by pool 2's vault itself (inputs {failing:?})");
}

#[test]
fn cc2_cannot_take_another_pools_lp_vault() {
    let victim_lp_vault = Kcc20::owned_by(OTHER_AMM, LP_TOTAL);
    let b = honest_a_to_b(SwapOpts { steal: Some((LP_ID, victim_lp_vault)), ..Default::default() });
    // DexSwap also forbids any LP input of its own LP token.
    assert!(!failing_inputs(&b).is_empty(), "CC2 must be refused");
    println!("✓ CC2: another pool's LP vault taken inside a swap → refused");
}

// ══════════════════════════════════════════════════════════════
// Assets sent to the AMM covenant outside the three vaults (F3)
// ══════════════════════════════════════════════════════════════

#[test]
fn cc3_f3_stray_token_owned_by_the_amm_is_claimable() {
    // FINDING F3 (LOW, characterization). Token C sent by mistake to the
    // AMM covenant (owner = AMM, 0x04). KCC20 releases it whenever the AMM
    // is an input, and no DEX contract constrains token C: anyone can take
    // it in any pool transaction. Pool reserves are NOT affected.
    let stray = Kcc20::vault(123_456);
    let b = honest_a_to_b(SwapOpts { steal: Some((TOKEN_C, stray)), ..Default::default() });
    assert_ok(&b, "CC3 stray token claimed");
    println!("✓ CC3 (F3): a stray token C UTXO owned by the AMM is claimed by anyone in a swap — reserves untouched");
}

#[test]
fn cc4_stray_pool_token_owned_by_the_amm_blocks_but_cannot_be_stolen() {
    // A second token-A UTXO owned by the AMM (a stray or a look-alike):
    // including it is refused (exactly one vault), so it can never be used
    // to move the real reserves.
    let b = honest_a_to_b(SwapOpts { second_vault_a: Some(10_000), ..Default::default() });
    assert_rejected_only_by(&b, IN_SWAP, "CC4");
    println!("✓ CC4: stray token-A UTXO owned by the AMM in a swap → refused by DexSwap");
}

// ══════════════════════════════════════════════════════════════
// Malicious KCC20 (no conservation rule)
// ══════════════════════════════════════════════════════════════

/// B → A swap where the trader's B input only holds `real_in` units.
fn b_to_a_with_inflated_input(kb: TokKind, real_in: i64) -> Built {
    let mut p = seeded_pool();
    p.cfg = Config { token_b_hash: kb.tmpl().hash, ..p.cfg };
    let db = 500_000_000;
    let x = max_out(p.reserve_b, p.reserve_a, db);
    swap_tx(p, -x, db, SwapOpts { user_in_override: Some(real_in), ..Default::default() })
}

#[test]
fn tc1_honest_token_cannot_be_inflated() {
    // Control with the standard token: bringing 1 unit while declaring
    // 500 000 000 + fee is refused by the token itself (conservation).
    let b = b_to_a_with_inflated_input(TokKind::Std, 1);
    let failing = failing_inputs(&b);
    assert!(!failing.is_empty() && b.run(IN_SWAP).is_ok(), "the standard token must be the one refusing");
    println!("✓ TC1: standard KCC20 — creating B from nothing → refused by the token (inputs {failing:?})");
}

#[test]
fn tc2_malicious_token_drains_only_its_own_pool() {
    // Characterization: a pool listing a NON-CONSERVING token is drained of
    // its other reserve (A) by tokens created from nothing. The DEX checks
    // token templates by hash, but cannot judge a token's rules: templates
    // must be whitelisted. Other pools are protected (CC1).
    let b = b_to_a_with_inflated_input(TokKind::Evil, 1);
    assert_ok(&b, "TC2 malicious token pool");
    println!("✓ TC2: pool (A, malicious token) drained of A with 1 real unit — only that pool; whitelisting required");
}

#[test]
fn tc3_token_type_must_match_the_committed_template() {
    // A malicious token impersonating the whitelisted token of a pool: its
    // template hash differs from the committed one, so DexSwap refuses it.
    let p = seeded_pool();
    let db = 500_000_000;
    let x = max_out(p.reserve_b, p.reserve_a, db);
    let b = swap_tx(p, -x, db, SwapOpts { real_b: Some(TokKind::Evil), ..Default::default() });
    assert_rejected_only_by(&b, IN_SWAP, "TC3");
    println!("✓ TC3: malicious token UTXOs presented as the pool's token B → refused by DexSwap (template hash)");
}

// ══════════════════════════════════════════════════════════════
// Wrapped Kaspa + DEX in one transaction
// ══════════════════════════════════════════════════════════════

fn bank_state(vault_balance: i64) -> Vec<(&'static str, V)> {
    vec![
        ("initialized", V::Bool(true)),
        ("wkas_token_id", V::Bytes(WKAS_ID.as_bytes().to_vec())),
        ("vault_balance", V::Int(vault_balance)),
    ]
}

/// KAS → B in ONE transaction: wrap X sompi into WKAS, swap them in a
/// WKAS / B pool, the trader receives B. `bank_shortfall` sompi are missing
/// from the bank (attack variant).
fn wrap_and_swap(bank_shortfall: i64) -> Built {
    let d = dex();
    let user = wallet();
    let mut p = seeded_pool();
    p.cfg = Config { token_a_id: WKAS_ID, ..p.cfg };
    let delta = IN_A;
    let fee = treasury_fee(delta);
    let x = delta + fee; // WKAS leaving the bank
    let y = max_out(p.reserve_a, p.reserve_b, delta);
    let next = p.with(p.reserve_a + delta, p.reserve_b - y, p.lp_vault, p.lp_supply);

    let circulating = 50_000_000_000i64;
    let bal = WKAS_TOTAL - circulating;
    let bank_val = DUST + circulating as u64;
    let bank_bc = d.wkas.instance(bank_state(bal));
    let bank_vault = Kcc20::owned_by(BANK_ID, bal);

    let amm_bc = p.amm_bytecode();
    let sw_bc = module_bytecode(&d.swap, AMM_ID);
    let mut sargs = vec![
        V::Array(vec![module_state()]),
        p.cfg.value(),
        V::Int(next.reserve_a),
        V::Int(next.reserve_b),
        V::Int(4),
        V::Int(6),
        V::Int(5),
        V::Int(-1),
        V::Int(fee),
    ];
    sargs.extend(token_lens(&p.cfg));
    build(
        vec![
            In::Cov {
                bytecode: amm_bc.clone(),
                cov: AMM_ID,
                value: DUST,
                sigscript: delegate_sigscript(&amm_bc, &next, &p.cfg, 1, &d.swap),
            },
            In::Cov { bytecode: sw_bc.clone(), cov: SWAP_ID, value: DUST, sigscript: d.swap.decl_sigscript("swap", sargs, &sw_bc) },
            In::Cov {
                bytecode: bank_bc.clone(),
                cov: BANK_ID,
                value: bank_val,
                sigscript: d.wkas.decl_sigscript("exchange", vec![V::Array(vec![obj(bank_state(bal - x))]), V::Int(3)], &bank_bc),
            },
            In::Vault { state: bank_vault, token: WKAS_ID },
            In::Vault { state: Kcc20::vault(p.reserve_a), token: WKAS_ID },
            In::Vault { state: Kcc20::vault(p.reserve_b), token: TOKEN_B },
            In::Wallet { value: x as u64 + 1_000_000 },
        ],
        vec![
            Out::Cov { bytecode: next.amm_bytecode(), cov: AMM_ID, auth: 0, value: DUST },
            Out::Cov { bytecode: sw_bc, cov: SWAP_ID, auth: 1, value: DUST },
            Out::Cov { bytecode: d.wkas.instance(bank_state(bal - x)), cov: BANK_ID, auth: 2, value: bank_val + (x - bank_shortfall) as u64 },
            Out::Token { state: Kcc20::owned_by(BANK_ID, bal - x), token: WKAS_ID },
            Out::Token { state: Kcc20::vault(next.reserve_a), token: WKAS_ID },
            Out::Token { state: Kcc20::p2pk(&TREASURY_OWNER, fee), token: WKAS_ID },
            Out::Token { state: Kcc20::vault(next.reserve_b), token: TOKEN_B },
            Out::Token { state: Kcc20::p2pk(&user.pk, y), token: TOKEN_B },
        ],
    )
}

#[test]
fn cc5_wrap_and_swap_in_one_transaction() {
    assert_ok(&wrap_and_swap(0), "CC5 wrap + swap");
    println!("✓ CC5: KAS → WKAS (wrap) → B (swap) in ONE transaction, treasury paid in WKAS → accepted");
}

#[test]
fn cc6_wrap_and_swap_with_missing_collateral() {
    // Same transaction, but the bank receives 1 sompi less than the WKAS it
    // releases into the pool.
    let b = wrap_and_swap(1);
    assert_rejected_only_by(&b, 2, "CC6 missing collateral");
    println!("✓ CC6: wrap + swap with 1 sompi of collateral missing → refused by WrappedKaspa");
}
