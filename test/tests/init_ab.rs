// ============================================================
// Tests A/B — DexAmm.init : genèse des modules + mint de toute l'offre LP
//
// Transaction d'init :
//   inputs  : 0 DexAmm (non initialisé, config sans modules)
//             1 PublicMint du LP token (remaining = LP_TOTAL), entrée `mint`
//             2, 3, 4 inputs de financement (autorisent les genèses)
//   outputs : 0 DexAmm' (config_hash avec les ids des modules)
//             1 DexSwap      (genèse autorisée par l'input 2, amm_id = AMM)
//             2 DexDeposit   (genèse autorisée par l'input 3)
//             3 DexWithdraw  (genèse autorisée par l'input 4)
//             4 PublicMint'  (remaining = 0)
//             5 vault LP     (LP_TOTAL, owner = AMM, borrow off)
//
// Les covenant ids des genèses sont les VRAIS ids KIP-20 (la VM les recalcule).
//
//   A — init honnête : TOUS les inputs l'acceptent ;
//   B — un seul élément faussé : refusé par DexAmm SEUL.
// ============================================================

#[path = "dex.rs"]
mod dex;
use dex::*;

use kaspa_consensus_core::Hash;

const IN_PM: usize = 1;
const OTHER_AMM: Hash = Hash::from_bytes(*b"OTHER_AMM_OTHER_AMM_OTHER_AMM_OT");

struct Cfg {
    /// Configuration avant init (ids des modules à zéro).
    config: Config,
    /// remaining / mint_amount du PublicMint LP en entrée.
    pm_remaining: i64,
    /// Owner du vault LP (AMM par défaut).
    lp_vault_owner: Option<Vec<u8>>,
    /// AMM inscrit dans l'état du DexDeposit créé.
    deposit_amm: Hash,
    /// Remplace l'id de DexDeposit enregistré par l'AMM.
    recorded_deposit_id: Option<Hash>,
}

impl Default for Cfg {
    fn default() -> Self {
        Cfg {
            config: Config::unlinked(),
            pm_remaining: LP_TOTAL,
            lp_vault_owner: None,
            deposit_amm: AMM_ID,
            recorded_deposit_id: None,
        }
    }
}

fn pm_state(remaining: i64, mint_amount: i64) -> Vec<(&'static str, V)> {
    let d = dex();
    vec![
        ("gen__kcc20_template", V::Bytes(d.kcc20.hash.to_vec())),
        ("gen__public_mint_template", V::Bytes(d.pm.hash.to_vec())),
        ("remaining", V::Int(remaining)),
        ("mint_amount", V::Int(mint_amount)),
        ("owner", V::Bytes(vec![0x11; 32])),
        ("extension_commitment", V::Bytes(EXT.to_vec())),
    ]
}

fn init_tx(c: Cfg) -> Built {
    let d = dex();

    let sw_bc = module_bytecode(&d.swap, AMM_ID);
    let dep_bc = module_bytecode(&d.deposit, c.deposit_amm);
    let wd_bc = module_bytecode(&d.withdraw, AMM_ID);
    let sw_id = genesis_id(2, 1, DUST, &sw_bc);
    let dep_id = genesis_id(3, 2, DUST, &dep_bc);
    let wd_id = genesis_id(4, 3, DUST, &wd_bc);

    let prev = Pool { cfg: c.config, ..Pool::fresh() };
    let next = Pool {
        cfg: Config { swap_id: sw_id, deposit_id: c.recorded_deposit_id.unwrap_or(dep_id), withdraw_id: wd_id, ..c.config },
        ..prev
    };

    let amm_bc = prev.amm_bytecode();
    let minted = LP_TOTAL;
    let pm_bc = d.pm.instance(pm_state(c.pm_remaining, c.pm_remaining));
    let pm_next_bc = d.pm.instance(pm_state(c.pm_remaining - minted, c.pm_remaining));

    let lp_vault = match &c.lp_vault_owner {
        Some(o) => Kcc20::p2pk(o, minted),
        None => Kcc20::vault(minted),
    };

    let init_args = vec![
        V::Array(vec![next.amm_value()]),
        c.config.value(),
        V::Int(1), // swap_out
        V::Int(2), // deposit_out
        V::Int(3), // withdraw_out
        V::Int(IN_PM as i64),
        V::Bytes(d.swap.hash.to_vec()),
        V::Bytes(d.deposit.hash.to_vec()),
        V::Bytes(d.withdraw.hash.to_vec()),
        V::Bytes(d.swap.pre.clone()),
        V::Bytes(d.swap.suf.clone()),
        V::Bytes(d.deposit.pre.clone()),
        V::Bytes(d.deposit.suf.clone()),
        V::Bytes(d.withdraw.pre.clone()),
        V::Bytes(d.withdraw.suf.clone()),
        V::Bytes(d.kcc20.pre.clone()),
        V::Bytes(d.kcc20.suf.clone()),
    ];
    let mint_args = vec![lp_vault.next_state(), V::Bytes(d.kcc20.pre.clone()), V::Bytes(d.kcc20.suf.clone())];

    build(
        vec![
            In::Cov { bytecode: amm_bc.clone(), cov: AMM_ID, value: DUST, sigscript: d.amm.decl_sigscript("init", init_args, &amm_bc) },
            In::Cov { bytecode: pm_bc.clone(), cov: LP_ID, value: DUST, sigscript: d.pm.entry_sigscript("mint", mint_args, &pm_bc) },
            In::Wallet { value: 1_000_000 },
            In::Wallet { value: 1_000_000 },
            In::Wallet { value: 1_000_000 },
        ],
        vec![
            Out::Cov { bytecode: next.amm_bytecode(), cov: AMM_ID, auth: 0, value: DUST },
            Out::Cov { bytecode: sw_bc, cov: sw_id, auth: 2, value: DUST },
            Out::Cov { bytecode: dep_bc, cov: dep_id, auth: 3, value: DUST },
            Out::Cov { bytecode: wd_bc, cov: wd_id, auth: 4, value: DUST },
            Out::Cov { bytecode: pm_next_bc, cov: LP_ID, auth: IN_PM as u16, value: DUST },
            Out::Cov { bytecode: lp_vault.bytecode(), cov: LP_ID, auth: IN_PM as u16, value: DUST },
        ],
    )
}

#[test]
fn i1a_init_ok() {
    assert_ok(&init_tx(Cfg::default()), "I1A init");
    println!("✓ I1A : init — 3 modules créés et liés, {LP_TOTAL} LP mintés dans le vault LP");
}

#[test]
fn i2b_publicmint_not_emptied() {
    let b = init_tx(Cfg { pm_remaining: 2 * LP_TOTAL, ..Default::default() });
    assert_rejected_only_by(&b, IN_AMM, "I2B PublicMint non vidé");
    println!("✓ I2B : PublicMint LP pas entièrement minté → refusé par DexAmm");
}

#[test]
fn i3b_lp_vault_not_owned_by_amm() {
    let thief = wallet();
    let b = init_tx(Cfg { lp_vault_owner: Some(thief.pk), ..Default::default() });
    assert_rejected_only_by(&b, IN_AMM, "I3B vault LP détourné");
    println!("✓ I3B : offre LP mintée vers un tiers au lieu du vault → refusé par DexAmm");
}

#[test]
fn i4b_module_bound_to_other_amm() {
    let b = init_tx(Cfg { deposit_amm: OTHER_AMM, ..Default::default() });
    assert_rejected_only_by(&b, IN_AMM, "I4B module lié à un autre AMM");
    println!("✓ I4B : DexDeposit créé pour un autre AMM → refusé par DexAmm");
}

#[test]
fn i5b_wrong_recorded_module_id() {
    let b = init_tx(Cfg { recorded_deposit_id: Some(Hash::from_bytes([9; 32])), ..Default::default() });
    assert_rejected_only_by(&b, IN_AMM, "I5B mauvais id enregistré");
    println!("✓ I5B : l'AMM enregistre un id de DexDeposit faux → refusé par DexAmm");
}

#[test]
fn i6b_init_twice() {
    let b = init_tx(Cfg { config: Config::linked(), ..Default::default() });
    assert_rejected_only_by(&b, IN_AMM, "I6B double init");
    println!("✓ I6B : deuxième init → refusé par DexAmm");
}

#[test]
fn i7b_same_token_twice() {
    let b = init_tx(Cfg { config: Config { token_b_id: TOKEN_A, ..Config::unlinked() }, ..Default::default() });
    assert_rejected_only_by(&b, IN_AMM, "I7B A == B");
    println!("✓ I7B : pool A / A → refusé par DexAmm");
}

#[test]
fn i8b_lp_equals_a() {
    let b = init_tx(Cfg { config: Config { token_a_id: LP_ID, ..Config::unlinked() }, ..Default::default() });
    assert_rejected_only_by(&b, IN_AMM, "I8B LP == A");
    println!("✓ I8B : LP token identique au token A → refusé par DexAmm");
}
