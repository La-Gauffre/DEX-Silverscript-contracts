// ============================================================
// PoolSecurity / LiquiditySecurity / EconomicSecurity
//
// Attempts to drain a pool or extract more than a fair share through the
// liquidity paths (DexDeposit / DexWithdraw) and through economic sequences
// (round trips, first-depositor inflation).
// ============================================================

#[path = "dex.rs"]
mod dex;
use dex::*;

const DL: i64 = 100_000_000;

// ══════════════════════════════════════════════════════════════
// LP accounting
// ══════════════════════════════════════════════════════════════

#[test]
fn lq1_withdraw_with_lp_supply_too_high() {
    // lp_supply' left 1 too high: the burnt LP would not be fully accounted,
    // diluting later withdrawals less than it should.
    let p = seeded_pool();
    let (da, db) = max_redeem(p, DL);
    let b = withdraw_tx(p, DL, da, db, LiqOpts { supply_delta: 1, ..Default::default() });
    assert_rejected_only_by(&b, IN_MODULE, "LQ1");
    println!("✓ LQ1: withdrawal with lp_supply' + 1 → refused by DexWithdraw");
}

#[test]
fn lq2_withdraw_with_lp_supply_too_low() {
    let p = seeded_pool();
    let (da, db) = max_redeem(p, DL);
    let b = withdraw_tx(p, DL, da, db, LiqOpts { supply_delta: -1, ..Default::default() });
    assert_rejected_only_by(&b, IN_MODULE, "LQ2");
    println!("✓ LQ2: withdrawal with lp_supply' − 1 → refused by DexWithdraw");
}

#[test]
fn lq3_deposit_with_lp_supply_too_low() {
    // LP issued but lp_supply' under-counted: later withdrawals would be
    // over-paid.
    let p = seeded_pool();
    let (da, db) = (1_000_000_000, 100_000_000);
    let dl = max_mint(p, da, db);
    let b = deposit_tx(p, da, db, dl, p.lp_supply + dl, LiqOpts { supply_delta: -1, ..Default::default() });
    assert_rejected_only_by(&b, IN_MODULE, "LQ3");
    println!("✓ LQ3: deposit with lp_supply' − 1 → refused by DexDeposit");
}

#[test]
fn lq4_withdraw_someone_elses_lp() {
    // The LP being burnt belong to a victim; the attacker signs instead.
    let p = seeded_pool();
    let (da, db) = max_redeem(p, DL);
    let b = withdraw_tx(p, DL, da, db, LiqOpts { foreign_signer: true, ..Default::default() });
    let failing = failing_inputs(&b);
    assert!(!failing.is_empty(), "LQ4 must be refused");
    assert!(b.run(IN_MODULE).is_ok() && b.run(IN_AMM).is_ok(), "the refusal must come from the LP token");
    println!("✓ LQ4: burning a victim's LP with the attacker's signature → refused by the LP token (inputs {failing:?})");
}

#[test]
fn lq5_withdraw_before_any_deposit() {
    // Fresh pool (L = 0): nothing can be withdrawn, even with LP from
    // nowhere.
    let p = Pool::fresh();
    let b = withdraw_tx(p, 1, 0, 0, LiqOpts::default());
    assert!(b.run(IN_MODULE).is_err(), "LQ5: DexWithdraw must refuse");
    println!("✓ LQ5: withdrawal from a pool that never received liquidity → refused by DexWithdraw");
}

#[test]
fn lq6_withdraw_more_reserves_than_the_lp_are_worth() {
    // One more A and one more B than the burnt LP are worth.
    let p = seeded_pool();
    let (da, db) = max_redeem(p, DL);
    let b = withdraw_tx(p, DL, da + 1, db + 1, LiqOpts::default());
    assert_rejected_only_by(&b, IN_MODULE, "LQ6");
    println!("✓ LQ6: more A and B than the burnt LP are worth → refused by DexWithdraw");
}

// ══════════════════════════════════════════════════════════════
// Economic sequences (each step validated on the VM)
// ══════════════════════════════════════════════════════════════

#[test]
fn ec1_deposit_then_withdraw_never_profits() {
    // Unbalanced deposit followed by an immediate full withdrawal of the LP
    // received: the user never gets back more than they put in, token by
    // token.
    let p0 = seeded_pool();
    for (da, db) in [(1_000_000_000i64, 100_000_000i64), (1_000_000_000, 300_000_000), (3_000_000_000, 100_000_000), (7, 1)] {
        let dl = max_mint(p0, da, db);
        if dl <= 0 {
            continue;
        }
        assert_ok(&deposit_tx(p0, da, db, dl, p0.lp_supply + dl, LiqOpts::default()), "EC1 deposit");
        let p1 = p0.with(p0.reserve_a + da, p0.reserve_b + db, p0.lp_vault - dl, p0.lp_supply + dl);
        let (ra, rb) = max_redeem(p1, dl);
        assert_ok(&withdraw_tx(p1, dl, ra, rb, LiqOpts::default()), "EC1 withdraw");
        assert!(ra <= da && rb <= db, "round trip profit: deposited ({da},{db}) got ({ra},{rb})");
    }
    println!("✓ EC1: deposit + immediate withdrawal never returns more than deposited (4 ratios)");
}

#[test]
fn ec2_swap_round_trip_always_loses() {
    // A → B then B → A with everything received: the trader ends with less
    // A than they started with (LP fee twice, plus treasury fee).
    let mut p = seeded_pool();
    for x in [1_000i64, 1_000_000, 1_000_000_000] {
        let y = max_out(p.reserve_a, p.reserve_b, x);
        assert_ok(&swap_tx(p, x, -y, SwapOpts::default()), "EC2 A→B");
        p = p.with(p.reserve_a + x, p.reserve_b - y, p.lp_vault, p.lp_supply);
        if y == 0 {
            continue;
        }
        let back = max_out(p.reserve_b, p.reserve_a, y);
        assert_ok(&swap_tx(p, -back, y, SwapOpts::default()), "EC2 B→A");
        p = p.with(p.reserve_a - back, p.reserve_b + y, p.lp_vault, p.lp_supply);
        assert!(back < x, "round trip of {x} A returned {back} A");
    }
    println!("✓ EC2: A → B → A always returns less A than spent (3 sizes)");
}

#[test]
fn ec3_first_depositor_inflation_attack_is_unprofitable() {
    // Classic share-price inflation: the attacker makes the first (tiny)
    // deposit, then donates a large amount through a deposit that mints only
    // 1 LP, so that a victim's deposit rounds down. MIN_LIQUIDITY locks 1000
    // LP forever, so most of the donation belongs to the locked share.
    let fresh = Pool::fresh();

    // 1. Attacker first deposit: 1001 A + 1001 B → 1 LP (+1000 locked).
    let (a0, b0) = (1_001i64, 1_001i64);
    let dl0 = first_mint(a0, b0);
    assert_eq!(dl0, 1);
    assert_ok(&deposit_tx(fresh, a0, b0, dl0, dl0 + MIN_LIQUIDITY, LiqOpts::default()), "EC3 first deposit");
    let p1 = fresh.with(a0, b0, LP_TOTAL - dl0, dl0 + MIN_LIQUIDITY);

    // 2. Attacker donation: 10^9 A + 10^9 B for a single LP.
    let don = 1_000_000_000i64;
    assert_ok(&deposit_tx(p1, don, don, 1, p1.lp_supply + 1, LiqOpts::default()), "EC3 donation");
    let p2 = p1.with(a0 + don, b0 + don, p1.lp_vault - 1, p1.lp_supply + 1);

    // 3. Victim deposit sized to lose the most to rounding (just under 2 LP).
    let v = (2 * p2.reserve_a as i128 / p2.lp_supply as i128) as i64 - 1;
    let dlv = max_mint(p2, v, v);
    assert!(dlv >= 1);
    assert_ok(&deposit_tx(p2, v, v, dlv, p2.lp_supply + dlv, LiqOpts::default()), "EC3 victim");
    let p3 = p2.with(p2.reserve_a + v, p2.reserve_b + v, p2.lp_vault - dlv, p2.lp_supply + dlv);

    // 4. Attacker withdraws their 2 LP.
    let (ra, rb) = max_redeem(p3, 2);
    assert_ok(&withdraw_tx(p3, 2, ra, rb, LiqOpts::default()), "EC3 attacker exit");
    let spent = (a0 + don) + (b0 + don);
    let got = ra + rb;
    assert!(got < spent, "inflation attack profitable: spent {spent}, got {got}");
    println!("✓ EC3: inflation attack — attacker spent {spent}, recovered {got} (loss {}), victim got {dlv} LP for {v}+{v}", spent - got);
}

#[test]
fn ec4_withdrawals_cannot_touch_min_liquidity() {
    // Even burning every circulating LP leaves the locked MIN_LIQUIDITY
    // share in the pool (reserves never reach zero through withdrawals).
    let p = seeded_pool();
    let dl = p.lp_supply - MIN_LIQUIDITY;
    let (da, db) = max_redeem(p, dl);
    assert_ok(&withdraw_tx(p, dl, da, db, LiqOpts::default()), "EC4");
    assert!(p.reserve_a - da > 0 && p.reserve_b - db > 0);
    let b = withdraw_tx(p, dl, p.reserve_a, p.reserve_b, LiqOpts::default());
    assert_rejected_only_by(&b, IN_MODULE, "EC4 drain");
    println!("✓ EC4: all circulating LP burnt → reserves stay > 0; draining both reserves → refused by DexWithdraw");
}

#[test]
fn lq7_f4_lp_vault_exhaustion_blocks_deposits() {
    // FINDING F4 (LOW, liveness — fixed). The LP supply is pre-minted
    // (lp_total). When a deposit would need more LP than the vault still
    // holds, it is refused. Since the fix, DexAmm.init requires
    // lp_total ≥ 2^62 − 1 (AC9), which makes this state unreachable (the
    // share value never decreases and reserves are < 2^62, so
    // L ≤ sqrt(A·B) < 2^62). This test forces the state artificially to
    // check that the module still refuses it.
    let mut p = seeded_pool();
    p.lp_vault = 50; // almost exhausted
    let (da, db) = (1_000_000_000, 100_000_000);
    let dl = max_mint(p, da, db);
    assert!(dl > p.lp_vault);
    let b = deposit_tx(p, da, db, dl, p.lp_supply + dl, LiqOpts::default());
    assert!(b.run(IN_MODULE).is_err(), "LQ7: DexDeposit must refuse");
    // The deposit still works when it fits in the vault (it then mints
    // fewer LP than the maximum: the surplus is a donation).
    assert_ok(&deposit_tx(p, da, db, p.lp_vault, p.lp_supply + p.lp_vault, LiqOpts::default()), "LQ7 fits");
    println!("✓ LQ7 (F4): deposit needing {dl} LP with only {} left in the LP vault → refused; capped deposit accepted", p.lp_vault);
}
