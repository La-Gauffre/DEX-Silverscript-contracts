// ============================================================
// Tests A/B — pools dont les tokens A et B sont de TYPES KCC20 différents
//
// Types utilisés (même structure d'état, limites différentes) :
//   Std  2 délégués / 3 sorties   DEX/kcc20.sil
//   Kr   9 délégués / 10 sorties  KaspaRocket-Silverscript-Contract/kcc20.sil
//   Big  20 délégués / 20 sorties variante de test de DEX/kcc20.sil, plus
//        permissive que le DEX : elle sert à isoler la limite PROPRE au DEX
//        (MAX_KCC20_SCAN = 10 inputs d'un même token par transaction).
//
//   A — transaction honnête : TOUS les inputs l'acceptent ;
//   B — un seul paramètre faussé : refusée par DexSwap SEUL.
//
// Voir TESTS.md.
// ============================================================

#[path = "dex.rs"]
mod dex;
use dex::*;

/// Pool de référence dont A et B sont des types donnés.
fn pool(ka: TokKind, kb: TokKind) -> Pool {
    let mut p = seeded_pool();
    p.cfg = Config { token_a_hash: ka.tmpl().hash, token_b_hash: kb.tmpl().hash, ..Config::linked() };
    p
}

/// Swap sur un pool mixte : le token apporté est réparti sur `n_utxos`
/// UTXOs ; `real_b` force le type réel des UTXOs B.
fn swap(p: Pool, da: i64, db: i64, n_utxos: usize, real_b: Option<TokKind>) -> Built {
    swap_tx(p, da, db, SwapOpts { n_utxos, real_b, ..Default::default() })
}

const IN_A: i64 = 1_000_000_000;
const IN_B: i64 = 90_000_000;

// ══════════════════════════════════════════════════════════════
// M1. A = Std (3 sorties), B = KaspaRocket (10 sorties)
// ══════════════════════════════════════════════════════════════

#[test]
fn m1a_std_to_kr_swap() {
    let p = pool(TokKind::Std, TokKind::Kr);
    let y = max_out(p.reserve_a, p.reserve_b, IN_A);
    assert_ok(&swap(p, IN_A, -y, 1, None), "M1A Std → Kr");
    println!("✓ M1A : swap A (2/3) → B (KaspaRocket 9/10) accepté");
}

#[test]
fn m1b_std_to_kr_one_too_many() {
    let p = pool(TokKind::Std, TokKind::Kr);
    let y = max_out(p.reserve_a, p.reserve_b, IN_A) + 1;
    assert_rejected_only_by(&swap(p, IN_A, -y, 1, None), IN_SWAP, "M1B +1");
    println!("✓ M1B : 1 B de trop sur un pool mixte → refusé par DexSwap");
}

#[test]
fn m2a_kr_to_std_with_ten_inputs() {
    // B (KaspaRocket) apporté en 9 UTXOs : vault B + 9 délégués = 10 inputs B,
    // le maximum du token KaspaRocket ET du DEX. Sorties B : vault B' et la
    // trésorerie.
    let p = pool(TokKind::Std, TokKind::Kr);
    let x = max_out(p.reserve_b, p.reserve_a, IN_B);
    assert_ok(&swap(p, -x, IN_B, 9, None), "M2A 10 inputs B");
    println!("✓ M2A : swap B → A avec 10 inputs B (KaspaRocket) accepté");
}

#[test]
fn m3a_deposit_on_mixed_pool() {
    let p = pool(TokKind::Std, TokKind::Kr);
    let (da, db) = (1_000_000_000, 100_000_000);
    let dl = max_mint(p, da, db);
    assert_ok(&deposit_tx(p, da, db, dl, p.lp_supply + dl, LiqOpts::default()), "M3A dépôt mixte");
    println!("✓ M3A : dépôt sur un pool 2/3 + KaspaRocket accepté ({dl} LP)");
}

#[test]
fn m4a_withdraw_on_mixed_pool() {
    let p = pool(TokKind::Std, TokKind::Kr);
    let (da, db) = max_redeem(p, 100_000_000);
    assert_ok(&withdraw_tx(p, 100_000_000, da, db, LiqOpts::default()), "M4A retrait mixte");
    println!("✓ M4A : retrait sur un pool 2/3 + KaspaRocket accepté");
}

#[test]
fn m5b_config_type_mismatch() {
    // La config annonce B en type 2/3, mais les UTXOs B sont KaspaRocket.
    let p = pool(TokKind::Std, TokKind::Std);
    let y = max_out(p.reserve_a, p.reserve_b, IN_A);
    assert_rejected_only_by(&swap(p, IN_A, -y, 1, Some(TokKind::Kr)), IN_SWAP, "M5B type ≠ config");
    println!("✓ M5B : UTXOs B d'un autre type que celui de la config → refusé par DexSwap");
}

// ══════════════════════════════════════════════════════════════
// M6. A = KaspaRocket, B = Big : deux types non standards
// ══════════════════════════════════════════════════════════════

#[test]
fn m6a_kr_to_big_swap() {
    let p = pool(TokKind::Kr, TokKind::Big);
    let y = max_out(p.reserve_a, p.reserve_b, IN_A);
    assert_ok(&swap(p, IN_A, -y, 3, None), "M6A Kr → Big");
    println!("✓ M6A : swap A (KaspaRocket) → B (20/20), A apporté en 3 UTXOs, accepté");
}

// ══════════════════════════════════════════════════════════════
// M7. Limite PROPRE au DEX : 10 inputs d'un même token par transaction
// ══════════════════════════════════════════════════════════════

#[test]
fn m7a_big_token_ten_inputs() {
    let p = pool(TokKind::Std, TokKind::Big);
    let x = max_out(p.reserve_b, p.reserve_a, IN_B);
    assert_ok(&swap(p, -x, IN_B, 9, None), "M7A 10 inputs Big");
    println!("✓ M7A : token 20/20, 10 inputs B → accepté");
}

#[test]
fn m7b_big_token_eleven_inputs() {
    // Le token 20/20 accepte 11 inputs ; le DEX (MAX_KCC20_SCAN = 10) non.
    let p = pool(TokKind::Std, TokKind::Big);
    let x = max_out(p.reserve_b, p.reserve_a, IN_B);
    assert_rejected_only_by(&swap(p, -x, IN_B, 10, None), IN_SWAP, "M7B 11 inputs Big");
    println!("✓ M7B : token 20/20, 11 inputs B → le token accepte, refusé par DexSwap (limite de 10)");
}
