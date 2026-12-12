// ============================================================
// Tests A/B — mint (dépôt) et burn (retrait) de LP tokens, paire A / B
//
// Les LP sont émis à l'avance dans le vault LP :
//   « mint » = des LP SORTENT du vault LP vers le déposant  (DexDeposit)
//   « burn » = des LP REVIENNENT dans le vault LP           (DexWithdraw)
//
//   A — transaction honnête : TOUS les inputs l'acceptent (3 tokens exécutés) ;
//   B — un seul paramètre faussé : refusée par le contrat attendu SEUL.
//
// Voir TESTS.md.
// ============================================================

#[path = "dex.rs"]
mod dex;
use dex::*;

fn no_module() -> LiqOpts {
    LiqOpts { with_module: false, ..Default::default() }
}

// ══════════════════════════════════════════════════════════════
// 1. MINT — premier dépôt
// ══════════════════════════════════════════════════════════════

#[test]
fn t1a_first_mint_exact() {
    let dl = first_mint(SEED_A, SEED_B);
    let b = deposit_tx(Pool::fresh(), SEED_A, SEED_B, dl, dl + MIN_LIQUIDITY, LiqOpts::default());
    assert_ok(&b, "1A premier dépôt");
    println!("✓ 1A : premier dépôt, {dl} LP mintés (isqrt(da·db) − MIN_LIQUIDITY)");
}

#[test]
fn t1b_first_mint_one_too_many() {
    let dl = first_mint(SEED_A, SEED_B) + 1;
    let b = deposit_tx(Pool::fresh(), SEED_A, SEED_B, dl, dl + MIN_LIQUIDITY, LiqOpts::default());
    assert_rejected_only_by(&b, IN_MODULE, "1B premier dépôt +1 LP");
    println!("✓ 1B : 1 LP de trop au premier dépôt → refusé par DexDeposit");
}

// ══════════════════════════════════════════════════════════════
// 2. MINT — dépôt suivant (proportionnel)
// ══════════════════════════════════════════════════════════════

const DA: i64 = 1_000_000_000; // 10 % de la réserve A
const DB: i64 = 100_000_000; // 10 % de la réserve B

#[test]
fn t2a_second_mint_proportional() {
    let p = seeded_pool();
    let dl = max_mint(p, DA, DB);
    assert_ok(&deposit_tx(p, DA, DB, dl, p.lp_supply + dl, LiqOpts::default()), "2A dépôt proportionnel");
    println!("✓ 2A : dépôt de 10 %, {dl} LP mintés (min(da·L/A, db·L/B))");
}

#[test]
fn t2b_second_mint_one_too_many() {
    let p = seeded_pool();
    let dl = max_mint(p, DA, DB) + 1;
    let b = deposit_tx(p, DA, DB, dl, p.lp_supply + dl, LiqOpts::default());
    assert_rejected_only_by(&b, IN_MODULE, "2B dépôt +1 LP");
    println!("✓ 2B : 1 LP de trop sur un dépôt proportionnel → refusé par DexDeposit");
}

#[test]
fn t2c_second_mint_supply_not_updated() {
    let p = seeded_pool();
    let dl = max_mint(p, DA, DB);
    let b = deposit_tx(p, DA, DB, dl, p.lp_supply, LiqOpts::default());
    assert_rejected_only_by(&b, IN_MODULE, "2C lp_supply non mis à jour");
    println!("✓ 2C : LP mintés sans mise à jour de lp_supply → refusé par DexDeposit");
}

#[test]
fn t2d_one_sided_deposit() {
    // Dépôt de A seul (db = 0) : aucun LP ne peut être minté.
    let p = seeded_pool();
    let b = deposit_tx(p, DA, 0, 1, p.lp_supply + 1, LiqOpts::default());
    assert_rejected_only_by(&b, IN_MODULE, "2D dépôt d'un seul côté");
    println!("✓ 2D : dépôt d'un seul token → refusé par DexDeposit");
}

// ══════════════════════════════════════════════════════════════
// 3. MINT sans module de dépôt
// ══════════════════════════════════════════════════════════════

#[test]
fn t3b_mint_without_deposit_module() {
    let p = seeded_pool();
    let dl = max_mint(p, DA, DB);
    let b = deposit_tx(p, DA, DB, dl, p.lp_supply + dl, no_module());
    assert_rejected_only_by(&b, IN_AMM, "3B mint sans DexDeposit");
    println!("✓ 3B : LP sortis du vault sans DexDeposit → refusé par DexAmm");
}

// ══════════════════════════════════════════════════════════════
// 4. BURN — retrait proportionnel
// ══════════════════════════════════════════════════════════════

const DL_BURN: i64 = 100_000_000;

#[test]
fn t4a_burn_proportional() {
    let p = seeded_pool();
    let (da, db) = max_redeem(p, DL_BURN);
    assert_ok(&withdraw_tx(p, DL_BURN, da, db, LiqOpts::default()), "4A retrait proportionnel");
    println!("✓ 4A : {DL_BURN} LP brûlés → {da} A + {db} B rendus");
}

#[test]
fn t4b_burn_one_a_too_many() {
    let p = seeded_pool();
    let (da, db) = max_redeem(p, DL_BURN);
    let b = withdraw_tx(p, DL_BURN, da + 1, db, LiqOpts::default());
    assert_rejected_only_by(&b, IN_MODULE, "4B retrait +1 A");
    println!("✓ 4B : 1 A de trop rendu → refusé par DexWithdraw");
}

#[test]
fn t4c_burn_one_b_too_many() {
    let p = seeded_pool();
    let (da, db) = max_redeem(p, DL_BURN);
    let b = withdraw_tx(p, DL_BURN, da, db + 1, LiqOpts::default());
    assert_rejected_only_by(&b, IN_MODULE, "4C retrait +1 B");
    println!("✓ 4C : 1 B de trop rendu → refusé par DexWithdraw");
}

// ══════════════════════════════════════════════════════════════
// 5. BURN — MIN_LIQUIDITY verrouillée
// ══════════════════════════════════════════════════════════════

#[test]
fn t5a_burn_down_to_min_liquidity() {
    let p = seeded_pool();
    let dl = p.lp_supply - MIN_LIQUIDITY;
    let (da, db) = max_redeem(p, dl);
    assert_ok(&withdraw_tx(p, dl, da, db, LiqOpts::default()), "5A retrait jusqu'à MIN_LIQUIDITY");
    println!("✓ 5A : tous les LP circulants brûlés, lp_supply = MIN_LIQUIDITY");
}

#[test]
fn t5b_burn_below_min_liquidity() {
    let p = seeded_pool();
    let dl = p.lp_supply - MIN_LIQUIDITY + 1;
    let (da, db) = max_redeem(p, dl);
    let b = withdraw_tx(p, dl, da, db, LiqOpts::default());
    assert_rejected_only_by(&b, IN_MODULE, "5B retrait sous MIN_LIQUIDITY");
    println!("✓ 5B : 1 LP sous MIN_LIQUIDITY → refusé par DexWithdraw");
}

// ══════════════════════════════════════════════════════════════
// 6. BURN sans module de retrait
// ══════════════════════════════════════════════════════════════

#[test]
fn t6b_burn_without_withdraw_module() {
    let p = seeded_pool();
    let (da, db) = max_redeem(p, DL_BURN);
    let b = withdraw_tx(p, DL_BURN, da, db, no_module());
    assert_rejected_only_by(&b, IN_AMM, "6B burn sans DexWithdraw");
    println!("✓ 6B : réserves retirées sans DexWithdraw → refusé par DexAmm");
}
