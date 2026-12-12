// ============================================================
// Tests A/B — liens entre l'AMM et ses modules, configuration
//
//   A — dépôt honnête (contrôle) ;
//   B — un seul lien faussé : refusé par le(s) contrat(s) attendu(s), tous
//       les autres inputs l'acceptent.
//
// Voir TESTS.md.
// ============================================================

#[path = "dex.rs"]
mod dex;
use dex::*;

use kaspa_consensus_core::Hash;

const OTHER_AMM: Hash = Hash::from_bytes(*b"OTHER_AMM_OTHER_AMM_OTHER_AMM_OT");
const OTHER_DEPOSIT: Hash = Hash::from_bytes(*b"OTHER_DEPOSIT_OTHER_DEPOSIT_OTHE");

fn deposit(pool: Pool, o: LiqOpts) -> Built {
    let (da, db) = (1_000_000_000, 100_000_000);
    let dl = max_mint(pool, da, db);
    deposit_tx(pool, da, db, dl, pool.lp_supply + dl, o)
}

#[test]
fn l0a_control_deposit() {
    assert_ok(&deposit(seeded_pool(), LiqOpts::default()), "L0A contrôle");
    println!("✓ L0A : dépôt avec les bons liens accepté (contrôle)");
}

#[test]
fn l1b_module_bound_to_other_amm() {
    let b = deposit(seeded_pool(), LiqOpts { module_amm: OTHER_AMM, ..Default::default() });
    if amm_checks_module_template() {
        // Avec le correctif IR1, DexAmm lit aussi l'état du module.
        assert_rejected_by(&b, &[IN_AMM, IN_MODULE], "L1B module d'un autre AMM");
    } else {
        assert_rejected_only_by(&b, IN_MODULE, "L1B module d'un autre AMM");
    }
    println!("✓ L1B : DexDeposit lié à un autre AMM → refusé par DexDeposit");
}

#[test]
fn l2b_amm_does_not_designate_module() {
    let b = deposit(seeded_pool(), LiqOpts { module_cov: Some(OTHER_DEPOSIT), ..Default::default() });
    assert_rejected_by(&b, &[IN_AMM, IN_MODULE], "L2B module non désigné");
    println!("✓ L2B : DexDeposit non désigné par l'AMM → refusé par DexAmm ET DexDeposit");
}

#[test]
fn l3b_amm_not_initialized() {
    let mut p = seeded_pool();
    p.cfg = Config::unlinked();
    let b = deposit(p, LiqOpts::default());
    assert_rejected_by(&b, &[IN_AMM, IN_MODULE], "L3B AMM non initialisé");
    println!("✓ L3B : AMM non initialisé → refusé par DexAmm ET DexDeposit");
}

#[test]
fn l4b_forged_config() {
    // Config passée en argument ≠ config_hash de l'AMM (token B remplacé).
    let p = seeded_pool();
    let forged = Config { token_b_id: Hash::from_bytes([0x42; 32]), ..p.cfg };
    let b = deposit(p, LiqOpts { cfg_arg: Some(forged), ..Default::default() });
    assert_rejected_by(&b, &[IN_AMM, IN_MODULE], "L4B config falsifiée");
    println!("✓ L4B : configuration falsifiée en argument → refusé par DexAmm ET DexDeposit");
}
