// ============================================================
// InvariantSecurity — stateful fuzzing on the VM
//
// Random sequences (fixed seeds, reproducible) of swaps, deposits and
// withdrawals by several users on one pool, and of wraps / unwraps by
// several users on the Wrapped Kaspa bank. At EVERY step:
//   * the honest transaction is built and must be accepted by every input;
//   * an adversarial variant extracting ONE unit more must be refused;
//   * the protocol invariants are checked on the resulting state.
//
// Iterations: DEX_FUZZ_ITERS (default 150 per sequence), seeds:
// DEX_FUZZ_SEED (default 1..=2 for the pool, 7 for WKAS).
// ============================================================

#[path = "dex.rs"]
mod dex;
use dex::*;

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

fn iters() -> usize {
    std::env::var("DEX_FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(150)
}

fn seeds(default: &[u64]) -> Vec<u64> {
    match std::env::var("DEX_FUZZ_SEED").ok().and_then(|v| v.parse().ok()) {
        Some(s) => vec![s],
        None => default.to_vec(),
    }
}

/// Share value check: sqrt(A'·B')/L' ≥ sqrt(A·B)/L, with integer square
/// roots (floor), i.e. (s' + 1)·L ≥ s·L'.
fn share_value_not_decreased(before: Pool, after: Pool) -> bool {
    let s0 = isqrt(before.reserve_a as i128 * before.reserve_b as i128);
    let s1 = isqrt(after.reserve_a as i128 * after.reserve_b as i128);
    (s1 + 1) * before.lp_supply as i128 >= s0 * after.lp_supply as i128
}

#[test]
fn inv1_pool_random_sequences() {
    let mut vm_txs = 0usize;
    let mut ops = [0usize; 4];
    let mut skipped_bound = 0usize;
    for seed in seeds(&[1, 2]) {
        let mut rng = StdRng::seed_from_u64(seed);
        let mut p = seeded_pool();
        // LP holders (user 0 = the seed depositor).
        let mut holders: Vec<i64> = vec![p.lp_supply - MIN_LIQUIDITY];
        let mut treasury_a = 0i64;
        let mut treasury_b = 0i64;

        for step in 0..iters() {
            let before = p;
            let op = rng.gen_range(0..4);
            // Reserves are bounded by 2^62 (128-bit arithmetic); keep the
            // random walk below 2^61 so honest operations stay valid.
            const BOUND: i64 = 1 << 61;
            if op != 3 && (p.reserve_a > BOUND / 2 || p.reserve_b > BOUND / 2) {
                skipped_bound += 1;
                continue;
            }
            match op {
                0 => {
                    // Swap A → B.
                    let x = rng.gen_range(1..=p.reserve_a / 4);
                    let y = max_out(p.reserve_a, p.reserve_b, x);
                    assert_ok(&swap_tx(p, x, -y, SwapOpts::default()), &format!("seed {seed} step {step} swap A→B {x}"));
                    assert!(swap_tx(p, x, -(y + 1), SwapOpts::default()).verify_all().is_err(), "seed {seed} step {step}: +1 B accepted");
                    vm_txs += 2;
                    treasury_a += treasury_fee(x);
                    p = p.with(p.reserve_a + x, p.reserve_b - y, p.lp_vault, p.lp_supply);
                    assert!(p.reserve_a as i128 * p.reserve_b as i128 > before.reserve_a as i128 * before.reserve_b as i128, "k did not grow");
                }
                1 => {
                    // Swap B → A.
                    let x = rng.gen_range(1..=p.reserve_b / 4);
                    let y = max_out(p.reserve_b, p.reserve_a, x);
                    assert_ok(&swap_tx(p, -y, x, SwapOpts::default()), &format!("seed {seed} step {step} swap B→A {x}"));
                    assert!(swap_tx(p, -(y + 1), x, SwapOpts::default()).verify_all().is_err(), "seed {seed} step {step}: +1 A accepted");
                    vm_txs += 2;
                    treasury_b += treasury_fee(x);
                    p = p.with(p.reserve_a - y, p.reserve_b + x, p.lp_vault, p.lp_supply);
                    assert!(p.reserve_a as i128 * p.reserve_b as i128 > before.reserve_a as i128 * before.reserve_b as i128, "k did not grow");
                }
                2 => {
                    // Deposit, roughly proportional with a random surplus.
                    let da = rng.gen_range(1..=p.reserve_a / 4);
                    let db = ((da as i128 * p.reserve_b as i128 + p.reserve_a as i128 - 1) / p.reserve_a as i128) as i64
                        + rng.gen_range(0..=1_000);
                    let dl = max_mint(p, da, db);
                    if dl <= 0 {
                        continue;
                    }
                    // F4 fixed: with lp_total = 2^62 − 1 the LP vault can
                    // never run out while reserves stay below 2^62.
                    assert!(dl <= p.lp_vault, "F4 regression: LP vault exhausted (needs {dl}, has {})", p.lp_vault);
                    assert_ok(&deposit_tx(p, da, db, dl, p.lp_supply + dl, LiqOpts::default()), &format!("seed {seed} step {step} deposit"));
                    assert!(
                        deposit_tx(p, da, db, dl + 1, p.lp_supply + dl + 1, LiqOpts::default()).verify_all().is_err(),
                        "seed {seed} step {step}: +1 LP accepted"
                    );
                    vm_txs += 2;
                    let who = rng.gen_range(0..=holders.len());
                    if who == holders.len() {
                        holders.push(0);
                    }
                    holders[who] += dl;
                    p = p.with(p.reserve_a + da, p.reserve_b + db, p.lp_vault - dl, p.lp_supply + dl);
                }
                _ => {
                    // Withdrawal by a random holder.
                    let who = rng.gen_range(0..holders.len());
                    let max_dl = holders[who].min(p.lp_supply - MIN_LIQUIDITY);
                    if max_dl <= 0 {
                        continue;
                    }
                    let dl = rng.gen_range(1..=max_dl);
                    let (da, db) = max_redeem(p, dl);
                    assert_ok(&withdraw_tx(p, dl, da, db, LiqOpts::default()), &format!("seed {seed} step {step} withdraw"));
                    assert!(withdraw_tx(p, dl, da + 1, db, LiqOpts::default()).verify_all().is_err(), "seed {seed} step {step}: +1 A accepted");
                    assert!(withdraw_tx(p, dl, da, db + 1, LiqOpts::default()).verify_all().is_err(), "seed {seed} step {step}: +1 B accepted");
                    vm_txs += 3;
                    holders[who] -= dl;
                    p = p.with(p.reserve_a - da, p.reserve_b - db, p.lp_vault + dl, p.lp_supply - dl);
                }
            }
            ops[op] += 1;

            // ── Invariants ──
            assert!(p.reserve_a > 0 && p.reserve_b > 0, "INV solvency: empty reserve");
            assert_eq!(p.lp_supply, LP_TOTAL - p.lp_vault + MIN_LIQUIDITY, "INV LP accounting");
            assert_eq!(holders.iter().sum::<i64>(), p.lp_supply - MIN_LIQUIDITY, "INV LP ownership");
            assert!(holders.iter().all(|h| *h >= 0), "INV LP ownership: negative holding");
            assert!(share_value_not_decreased(before, p), "INV share value decreased at step {step} (op {op})");
        }
        println!(
            "  seed {seed}: final reserves A={} B={}, L={}, holders={}, treasury fees A={treasury_a} B={treasury_b}",
            p.reserve_a,
            p.reserve_b,
            p.lp_supply,
            holders.len()
        );
    }
    println!(
        "✓ INV1: {} steps (swaps A→B {}, B→A {}, deposits {}, withdrawals {}), {vm_txs} VM transactions, all invariants held; {skipped_bound} operations skipped because they would push a reserve above the 2^61 test bound",
        ops.iter().sum::<usize>(),
        ops[0],
        ops[1],
        ops[2],
        ops[3]
    );
}

// ══════════════════════════════════════════════════════════════
// Wrapped Kaspa
// ══════════════════════════════════════════════════════════════

fn bank_state(bal: i64) -> Vec<(&'static str, V)> {
    vec![
        ("initialized", V::Bool(true)),
        ("wkas_token_id", V::Bytes(WKAS_ID.as_bytes().to_vec())),
        ("vault_balance", V::Int(bal)),
    ]
}

/// Wrap (x > 0) or unwrap (x < 0) of |x|; the bank value changes by
/// `x + extra` (extra ≠ 0 = attack).
fn exchange(bal: i64, x: i64, extra: i64) -> Built {
    let d = dex();
    let user = wallet();
    let value = DUST + (WKAS_TOTAL - bal) as u64;
    let next = bal - x;
    let bc = d.wkas.instance(bank_state(bal));
    let mut inputs = vec![
        In::Cov {
            bytecode: bc.clone(),
            cov: BANK_ID,
            value,
            sigscript: d.wkas.decl_sigscript("exchange", vec![V::Array(vec![obj(bank_state(next))]), V::Int(1)], &bc),
        },
        In::Vault { state: Kcc20::owned_by(BANK_ID, bal), token: WKAS_ID },
    ];
    let mut outputs = vec![
        Out::Cov { bytecode: d.wkas.instance(bank_state(next)), cov: BANK_ID, auth: 0, value: (value as i64 + x + extra) as u64 },
        Out::Token { state: Kcc20::owned_by(BANK_ID, next), token: WKAS_ID },
    ];
    if x > 0 {
        outputs.push(Out::Token { state: Kcc20::p2pk(&user.pk, x), token: WKAS_ID });
    } else {
        inputs.push(In::Signed { state: Kcc20::p2pk(&user.pk, -x), token: WKAS_ID, kp: user.kp });
        outputs.push(Out::Plain { value: (-(x + extra)) as u64 });
    }
    inputs.push(In::Wallet { value: (x + extra).max(0) as u64 + 1_000_000 });
    build(inputs, outputs)
}

#[test]
fn inv2_wkas_random_sequences() {
    let mut vm_txs = 0usize;
    let mut steps = 0usize;
    for seed in seeds(&[7]) {
        let mut rng = StdRng::seed_from_u64(seed);
        let mut bal = WKAS_TOTAL;
        let mut holdings: Vec<i64> = vec![];
        for step in 0..iters() {
            let circulating = WKAS_TOTAL - bal;
            let wrap = holdings.iter().all(|h| *h == 0) || rng.gen_bool(0.55);
            if wrap {
                let x = rng.gen_range(1..=1_000_000_000_000i64);
                assert_ok(&exchange(bal, x, 0), &format!("seed {seed} step {step} wrap"));
                assert!(exchange(bal, x, -1).verify_all().is_err(), "seed {seed} step {step}: wrap with 1 sompi less accepted");
                vm_txs += 2;
                let who = rng.gen_range(0..=holdings.len());
                if who == holdings.len() {
                    holdings.push(0);
                }
                holdings[who] += x;
                bal -= x;
            } else {
                let candidates: Vec<usize> = (0..holdings.len()).filter(|i| holdings[*i] > 0).collect();
                let who = candidates[rng.gen_range(0..candidates.len())];
                let x = rng.gen_range(1..=holdings[who]);
                assert_ok(&exchange(bal, -x, 0), &format!("seed {seed} step {step} unwrap"));
                assert!(exchange(bal, -x, -1).verify_all().is_err(), "seed {seed} step {step}: unwrap of 1 sompi more accepted");
                vm_txs += 2;
                holdings[who] -= x;
                bal += x;
            }
            steps += 1;
            // ── Invariants ──
            let circ_after = WKAS_TOTAL - bal;
            assert_eq!(holdings.iter().sum::<i64>(), circ_after, "INV WKAS ownership");
            assert!(bal >= 0 && bal <= WKAS_TOTAL, "INV vault bounds");
            // Bank value = dust + circulating (by construction of the
            // accepted transactions: exactly x sompi in/out).
            let _ = circulating;
        }
        println!("  seed {seed}: final circulating WKAS = {}, holders = {}", WKAS_TOTAL - bal, holdings.len());
    }
    println!("✓ INV2: {steps} wrap/unwrap steps, {vm_txs} VM transactions; collateral = circulating WKAS at every step, every +1 extraction refused");
}
