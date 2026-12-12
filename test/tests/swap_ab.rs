// ============================================================
// Tests A/B — swap A ⇄ B (module DexSwap), et attaques sur les vaults
//
//   A — transaction honnête : TOUS les inputs l'acceptent ;
//   B — un seul paramètre faussé : refusée par le contrat attendu SEUL
//       (tokens compris, tous les autres inputs l'acceptent).
//
// Frais : 0,5 % pour les LP (gardés dans la réserve) + 0,3 % pour la
// trésorerie, en plus, dans le token entrant (voir treasury_ab.rs).
//
// Voir TESTS.md.
// ============================================================

#[path = "dex.rs"]
mod dex;
use dex::*;

const IN_A: i64 = 1_000_000_000; // 10 % de A
const IN_B: i64 = 50_000_000;

fn d() -> SwapOpts {
    SwapOpts::default()
}

// ══════════════════════════════════════════════════════════════
// S1. A → B
// ══════════════════════════════════════════════════════════════

#[test]
fn s1a_a_to_b_exact() {
    let p = seeded_pool();
    let y = max_out(p.reserve_a, p.reserve_b, IN_A);
    assert_ok(&swap_tx(p, IN_A, -y, d()), "S1A A→B");
    println!("✓ S1A : {IN_A} A → {y} B (frais LP 0,5 % + {} A à la trésorerie)", treasury_fee(IN_A));
}

#[test]
fn s1b_a_to_b_one_too_many() {
    let p = seeded_pool();
    let y = max_out(p.reserve_a, p.reserve_b, IN_A) + 1;
    assert_rejected_only_by(&swap_tx(p, IN_A, -y, d()), IN_SWAP, "S1B A→B +1");
    println!("✓ S1B : 1 B de trop → refusé par DexSwap");
}

#[test]
fn s1c_a_to_b_without_lp_fee() {
    let p = seeded_pool();
    let (x, y) = (p.reserve_a as i128, p.reserve_b as i128);
    let y_no_fee = (y - ceil_div(x * y, x + IN_A as i128)) as i64;
    assert!(y_no_fee > max_out(p.reserve_a, p.reserve_b, IN_A));
    assert_rejected_only_by(&swap_tx(p, IN_A, -y_no_fee, d()), IN_SWAP, "S1C sans frais LP");
    println!("✓ S1C : swap au prix sans frais LP ({y_no_fee} B) → refusé par DexSwap");
}

#[test]
fn s1d_lp_fee_stays_in_reserve() {
    // Les frais LP restent dans la réserve : A·B augmente strictement.
    let p = seeded_pool();
    let y = max_out(p.reserve_a, p.reserve_b, IN_A);
    let (k0, k1) = (p.reserve_a as i128 * p.reserve_b as i128, (p.reserve_a + IN_A) as i128 * (p.reserve_b - y) as i128);
    assert!(k1 > k0);
    assert_ok(&swap_tx(p, IN_A, -y, d()), "S1D k augmente");
    println!("✓ S1D : k passe de {k0} à {k1}");
}

// ══════════════════════════════════════════════════════════════
// S2. B → A
// ══════════════════════════════════════════════════════════════

#[test]
fn s2a_b_to_a_exact() {
    let p = seeded_pool();
    let x = max_out(p.reserve_b, p.reserve_a, IN_B);
    assert_ok(&swap_tx(p, -x, IN_B, d()), "S2A B→A");
    println!("✓ S2A : {IN_B} B → {x} A");
}

#[test]
fn s2b_b_to_a_one_too_many() {
    let p = seeded_pool();
    let x = max_out(p.reserve_b, p.reserve_a, IN_B) + 1;
    assert_rejected_only_by(&swap_tx(p, -x, IN_B, d()), IN_SWAP, "S2B B→A +1");
    println!("✓ S2B : 1 A de trop → refusé par DexSwap");
}

// ══════════════════════════════════════════════════════════════
// S3. Swaps sans entrée, sans module
// ══════════════════════════════════════════════════════════════

#[test]
fn s3b_take_both_sides() {
    let p = seeded_pool();
    assert_rejected_only_by(&swap_tx(p, -1, -1, d()), IN_SWAP, "S3B retrait des deux côtés");
    println!("✓ S3B : prendre A et B sans rien apporter → refusé par DexSwap");
}

#[test]
fn s3c_noop_swap() {
    // Swap sans effet : il déplacerait l'UTXO du pool gratuitement (blocage).
    let p = seeded_pool();
    assert_rejected_only_by(&swap_tx(p, 0, 0, d()), IN_SWAP, "S3C swap sans effet");
    println!("✓ S3C : swap qui ne change rien → refusé par DexSwap (anti-blocage)");
}

#[test]
fn s3d_swap_without_module() {
    let p = seeded_pool();
    let y = max_out(p.reserve_a, p.reserve_b, IN_A);
    let b = swap_tx(p, IN_A, -y, SwapOpts { with_module: false, ..d() });
    assert_rejected_only_by(&b, IN_AMM, "S3D sans DexSwap");
    println!("✓ S3D : réserves modifiées sans DexSwap → refusé par DexAmm");
}

// ══════════════════════════════════════════════════════════════
// V. Attaques sur les vaults pendant un swap
// ══════════════════════════════════════════════════════════════

fn honest() -> (Pool, i64) {
    let p = seeded_pool();
    (p, max_out(p.reserve_a, p.reserve_b, IN_A))
}

#[test]
fn v1b_swap_steals_lp_vault() {
    let (p, y) = honest();
    let b = swap_tx(p, IN_A, -y, SwapOpts { steal_lp_vault: true, ..d() });
    assert_rejected_only_by(&b, IN_SWAP, "V1B vol du vault LP");
    println!("✓ V1B : vault LP vidé pendant un swap → refusé par DexSwap");
}

#[test]
fn v2b_swap_with_second_vault() {
    let (p, y) = honest();
    let b = swap_tx(p, IN_A, -y, SwapOpts { second_vault_a: Some(5_000), ..d() });
    assert_rejected_only_by(&b, IN_SWAP, "V2B deux vaults A");
    println!("✓ V2B : deux UTXOs A possédés par l'AMM → refusé par DexSwap");
}

#[test]
fn v3b_swap_with_fake_vault() {
    let (p, y) = honest();
    let b = swap_tx(p, IN_A, -y, SwapOpts { fake_vault_a_amount: Some(p.reserve_a + 1), ..d() });
    assert_rejected_only_by(&b, IN_SWAP, "V3B faux vault A");
    println!("✓ V3B : copie du vault A au solde ≠ reserve_a → refusé par DexSwap");
}

#[test]
fn v4b_swap_with_borrow_enabled_vault() {
    let (p, y) = honest();
    let b = swap_tx(p, IN_A, -y, SwapOpts { vault_a_borrow: Some(BORROW_AMOUNT_THRESHOLD), ..d() });
    assert_rejected_only_by(&b, IN_SWAP, "V4B vault A borrow activé");
    println!("✓ V4B : vault A avec borrow activé → refusé par DexSwap");
}

#[test]
fn v5b_swap_with_forged_config() {
    let (p, y) = honest();
    let forged = Config { token_b_id: LP_ID, ..p.cfg };
    let b = swap_tx(p, IN_A, -y, SwapOpts { cfg_arg: Some(forged), ..d() });
    assert_rejected_by(&b, &[IN_AMM, IN_SWAP], "V5B config falsifiée");
    println!("✓ V5B : configuration falsifiée en argument → refusé par DexAmm ET DexSwap");
}
