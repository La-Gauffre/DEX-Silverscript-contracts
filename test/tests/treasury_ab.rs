// ============================================================
// Tests A/B — frais de trésorerie (0,3 % du token entrant, en plus des
// 0,5 % de frais LP), versés en token à l'owner KCC20 de la trésorerie :
//
//   (a) nouvel UTXO   : une sortie KCC20 owner = trésorerie, montant = frais ;
//   (b) borrow        : un UTXO existant de la trésorerie (borrow activé) est
//                       pris comme leader du token entrant et son montant
//                       augmente des frais, sans signature de la trésorerie.
//
//   A — transaction honnête : TOUS les inputs l'acceptent ;
//   B — un seul paramètre faussé : refusée par DexSwap SEUL.
// ============================================================

#[path = "dex.rs"]
mod dex;
use dex::*;

const IN_A: i64 = 1_000_000_000;
const IN_B: i64 = 50_000_000;
const EXISTING: i64 = 777;

fn a_to_b(o: SwapOpts) -> Built {
    let p = seeded_pool();
    let y = max_out(p.reserve_a, p.reserve_b, IN_A);
    swap_tx(p, IN_A, -y, o)
}

fn b_to_a(o: SwapOpts) -> Built {
    let p = seeded_pool();
    let x = max_out(p.reserve_b, p.reserve_a, IN_B);
    swap_tx(p, -x, IN_B, o)
}

fn borrow() -> SwapOpts {
    SwapOpts { treasury: Treasury::Borrow(EXISTING), ..Default::default() }
}

// ══════════════════════════════════════════════════════════════
// T1. Nouvel UTXO de trésorerie
// ══════════════════════════════════════════════════════════════

#[test]
fn t1a_new_utxo_exact_fee() {
    assert_ok(&a_to_b(SwapOpts::default()), "T1A nouvel UTXO");
    println!("✓ T1A : A→B, {} A (0,3 %) versés à la trésorerie dans un nouvel UTXO", treasury_fee(IN_A));
}

#[test]
fn t1b_new_utxo_fee_too_low() {
    let b = a_to_b(SwapOpts { treasury_paid: Some(treasury_fee(IN_A) - 1), ..Default::default() });
    assert_rejected_only_by(&b, IN_SWAP, "T1B frais -1");
    println!("✓ T1B : trésorerie payée 1 unité de moins → refusé par DexSwap");
}

#[test]
fn t1c_new_utxo_wrong_owner() {
    let b = a_to_b(SwapOpts { treasury_owner: Some([0x66; 32]), ..Default::default() });
    assert_rejected_only_by(&b, IN_SWAP, "T1C mauvais owner");
    println!("✓ T1C : frais versés à un autre owner → refusé par DexSwap");
}

#[test]
fn t1d_new_utxo_wrong_token() {
    // A entre, mais la trésorerie est payée en B (le token sortant).
    let b = a_to_b(SwapOpts { treasury_wrong_token: true, ..Default::default() });
    assert_rejected_only_by(&b, IN_SWAP, "T1D mauvais token");
    println!("✓ T1D : frais payés dans le token sortant au lieu du token entrant → refusé par DexSwap");
}

#[test]
fn t1e_new_utxo_b_to_a() {
    assert_ok(&b_to_a(SwapOpts::default()), "T1E B→A");
    println!("✓ T1E : B→A, {} B versés à la trésorerie", treasury_fee(IN_B));
}

#[test]
fn t1f_overpay_accepted() {
    let b = a_to_b(SwapOpts { treasury_paid: Some(treasury_fee(IN_A) + 1_000), ..Default::default() });
    assert_ok(&b, "T1F surpaiement");
    println!("✓ T1F : payer plus que les frais est accepté (pourboire)");
}

// ══════════════════════════════════════════════════════════════
// T2. Borrow d'un UTXO existant de la trésorerie
// ══════════════════════════════════════════════════════════════

#[test]
fn t2a_borrow_exact_fee() {
    assert_ok(&a_to_b(borrow()), "T2A borrow");
    println!(
        "✓ T2A : A→B, l'UTXO existant de la trésorerie passe de {EXISTING} à {} A (borrow, sans signature)",
        EXISTING + treasury_fee(IN_A)
    );
}

#[test]
fn t2b_borrow_fee_too_low() {
    let b = a_to_b(SwapOpts { treasury_paid: Some(treasury_fee(IN_A) - 1), ..borrow() });
    assert_rejected_only_by(&b, IN_SWAP, "T2B borrow frais -1");
    println!("✓ T2B : borrow avec 1 unité de moins → refusé par DexSwap");
}

#[test]
fn t2c_borrow_utxo_not_treasury() {
    // UTXO borrow-enabled d'un tiers : KCC20 accepte le borrow, DexSwap non.
    let b = a_to_b(SwapOpts { treasury_owner: Some([0x66; 32]), ..borrow() });
    assert_rejected_only_by(&b, IN_SWAP, "T2C borrow pas trésorerie");
    println!("✓ T2C : borrow d'un UTXO qui n'appartient pas à la trésorerie → refusé par DexSwap");
}

#[test]
fn t2d_borrow_b_to_a() {
    assert_ok(&b_to_a(borrow()), "T2D borrow B→A");
    println!("✓ T2D : B→A avec borrow de l'UTXO B de la trésorerie");
}

// ══════════════════════════════════════════════════════════════
// T3. Arrondis
// ══════════════════════════════════════════════════════════════

#[test]
fn t3a_tiny_swap_pays_one_unit() {
    // 1 unité entrante : frais = ceil(1 · 0,3 %) = 1.
    let p = seeded_pool();
    assert_eq!(treasury_fee(1), 1);
    assert_ok(&swap_tx(p, 1, 0, SwapOpts::default()), "T3A 1 unité");
    println!("✓ T3A : swap d'une seule unité → 1 unité versée à la trésorerie (arrondi au-dessus)");
}

#[test]
fn t3b_tiny_swap_zero_fee() {
    let p = seeded_pool();
    let b = swap_tx(p, 1, 0, SwapOpts { treasury_paid: Some(0), ..Default::default() });
    assert_rejected_only_by(&b, IN_SWAP, "T3B 0 frais");
    println!("✓ T3B : swap d'une unité sans frais de trésorerie → refusé par DexSwap");
}
