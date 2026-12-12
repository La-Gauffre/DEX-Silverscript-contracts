// ============================================================
// NetworkLimitsSecurity — do the DEX transactions fit the Kaspa network
// limits? (audit item R5 / I4)
//
// For each operation, the real script engine runs every input and reports
// the script units it consumed. From that we derive the minimum per-input
// compute budget (Toccata: u16 budget, 10 000 script units per unit) and
// compute, with rusty-kaspa's own MassCalculator and MAINNET parameters:
//   * compute mass   (size + script public keys + Σ budgets × 100 grams)
//   * transient mass (size × 4)
//   * storage mass   (KIP-9), which depends on the KAS value of the UTXOs.
// Limits checked: per-input budget ≤ 65 535, signature script ≤ 250 000
// bytes, block mass limits (compute 500 000, transient 1 000 000, storage
// 500 000); the pre-Toccata standard cap (100 000 per dimension) is
// reported too.
//
// The VM tests use a 10 000-sompi dust on every token / covenant UTXO. The
// storage mass is therefore also computed with the token and covenant UTXOs
// re-valued at realistic amounts, to find the minimum dust to deploy with.
// ============================================================

#[path = "dex.rs"]
mod dex;
use dex::*;

use kaspa_consensus_core::config::params::MAINNET_PARAMS;
use kaspa_consensus_core::hashing::sighash::SigHashReusedValuesUnsync;
use kaspa_consensus_core::mass::MassCalculator;
use kaspa_consensus_core::tx::{PopulatedTransaction, TransactionInput, UtxoEntry, VerifiableTransaction};
use kaspa_txscript::caches::Cache;
use kaspa_txscript::covenants::CovenantsContext;
use kaspa_txscript::{EngineCtx, EngineFlags, TxScriptEngine};

const SCRIPT_UNITS_PER_BUDGET_UNIT: u64 = 10_000;
const MAX_BUDGET: u64 = u16::MAX as u64;
const MAX_SIG_SCRIPT: usize = 250_000;
const BLOCK_COMPUTE: u64 = 500_000;
const BLOCK_TRANSIENT: u64 = 1_000_000;
const BLOCK_STORAGE: u64 = 500_000;
const PRE_TOCCATA_STANDARD: u64 = 100_000;

/// Script units consumed by every input (the transaction must be valid).
fn script_units(b: &Built) -> Vec<u64> {
    let reused = SigHashReusedValuesUnsync::new();
    let cache = Cache::new(10_000);
    let populated = PopulatedTransaction::new(&b.tx, b.entries.clone());
    let cov_ctx = CovenantsContext::from_tx(&populated).unwrap();
    (0..b.tx.inputs.len())
        .map(|i| {
            let input = b.tx.inputs[i].clone();
            let utxo = populated.utxo(i).unwrap();
            let mut vm = TxScriptEngine::from_transaction_input(
                &populated,
                &input,
                i,
                utxo,
                EngineCtx::new(&cache).with_reused(&reused).with_covenants_ctx(&cov_ctx),
                EngineFlags { covenants_enabled: true, sigop_script_units: 0.into() },
            );
            vm.execute().unwrap_or_else(|e| panic!("input {i} failed: {e:?}"));
            vm.used_script_units().0
        })
        .collect()
}

#[derive(Debug)]
struct Report {
    name: &'static str,
    inputs: usize,
    outputs: usize,
    max_sig_script: usize,
    max_input_budget: u64,
    compute: u64,
    transient: u64,
    storage_test_dust: Option<u64>,
    /// Minimum token / covenant UTXO value (sompi) keeping storage mass
    /// ≤ the pre-Toccata standard cap, among the candidates tried.
    min_dust_standard: Option<u64>,
    /// Same, for the Toccata block storage limit (500 000).
    min_dust_block: Option<u64>,
}

/// Same transaction with every token / covenant UTXO (inputs and outputs)
/// re-valued at `v` sompi; plain KAS outputs keep their value (≥ v).
fn storage_mass_with_dust(b: &Built, v: u64) -> Option<u64> {
    let calc = MassCalculator::new_with_consensus_params(&MAINNET_PARAMS);
    let mut tx = b.tx.clone();
    for o in tx.outputs.iter_mut() {
        o.value = if o.covenant.is_some() { v } else { o.value.max(v) };
    }
    let entries: Vec<UtxoEntry> = b
        .entries
        .iter()
        .map(|e| {
            let mut e = e.clone();
            if e.covenant_id.is_some() {
                e.amount = v;
            } else {
                e.amount = e.amount.max(v) + 100 * v; // wallet inputs fund the new outputs
            }
            e
        })
        .collect();
    let populated = PopulatedTransaction::new(&tx, entries);
    calc.calc_contextual_masses(&populated).map(|m| m.storage_mass)
}

fn measure(name: &'static str, b: &Built) -> Report {
    assert_ok(b, name);
    let units = script_units(b);
    let budgets: Vec<u16> = units
        .iter()
        .map(|u| {
            let budget = u.div_ceil(SCRIPT_UNITS_PER_BUDGET_UNIT).max(1);
            assert!(budget <= MAX_BUDGET, "{name}: an input needs a budget of {budget} > {MAX_BUDGET}");
            budget as u16
        })
        .collect();
    // Same transaction with v1 compute budgets, as a node would see it.
    let mut tx = b.tx.clone();
    tx.inputs = tx
        .inputs
        .iter()
        .zip(&budgets)
        .map(|(i, bu)| TransactionInput::new_with_compute_budget(i.previous_outpoint, i.signature_script.clone(), i.sequence, *bu))
        .collect();
    tx.finalize();
    let calc = MassCalculator::new_with_consensus_params(&MAINNET_PARAMS);
    let nc = calc.calc_non_contextual_masses(&tx);
    let populated = PopulatedTransaction::new(&tx, b.entries.clone());
    let storage = calc.calc_contextual_masses(&populated).map(|m| m.storage_mass);
    let candidates: Vec<u64> = [1u64, 2, 5, 10, 20, 50, 100, 200, 500, 1_000, 2_000, 5_000].iter().map(|k| k * 1_000_000).collect();
    let min_dust_standard = candidates.iter().copied().find(|v| storage_mass_with_dust(b, *v).is_some_and(|m| m <= PRE_TOCCATA_STANDARD));
    let min_dust_block = candidates.iter().copied().find(|v| storage_mass_with_dust(b, *v).is_some_and(|m| m <= BLOCK_STORAGE));
    let max_sig_script = b.tx.inputs.iter().map(|i| i.signature_script.len()).max().unwrap();
    Report {
        name,
        inputs: b.tx.inputs.len(),
        outputs: b.tx.outputs.len(),
        max_sig_script,
        max_input_budget: *budgets.iter().max().unwrap() as u64,
        compute: nc.compute_mass,
        transient: nc.transient_mass,
        storage_test_dust: storage,
        min_dust_standard,
        min_dust_block,
    }
}

fn bank_state(bal: i64) -> Vec<(&'static str, V)> {
    vec![
        ("initialized", V::Bool(true)),
        ("wkas_token_id", V::Bytes(WKAS_ID.as_bytes().to_vec())),
        ("vault_balance", V::Int(bal)),
    ]
}

fn exchange(x: i64) -> Built {
    let d = dex();
    let user = wallet();
    let bal = WKAS_TOTAL - 100_000_000_000;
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
        Out::Cov { bytecode: d.wkas.instance(bank_state(next)), cov: BANK_ID, auth: 0, value: (value as i64 + x) as u64 },
        Out::Token { state: Kcc20::owned_by(BANK_ID, next), token: WKAS_ID },
    ];
    if x > 0 {
        outputs.push(Out::Token { state: Kcc20::p2pk(&user.pk, x), token: WKAS_ID });
    } else {
        inputs.push(In::Signed { state: Kcc20::p2pk(&user.pk, -x), token: WKAS_ID, kp: user.kp });
        outputs.push(Out::Plain { value: (-x) as u64 });
    }
    inputs.push(In::Wallet { value: x.max(0) as u64 + 1_000_000 });
    build(inputs, outputs)
}

#[test]
fn net1_dex_transactions_fit_network_limits() {
    let p = seeded_pool();
    let x = 1_000_000_000;
    let y = max_out(p.reserve_a, p.reserve_b, x);
    let mut kr = seeded_pool();
    kr.cfg = Config { token_b_hash: TokKind::Kr.tmpl().hash, ..kr.cfg };
    let xb = 90_000_000;
    let ya = max_out(kr.reserve_b, kr.reserve_a, xb);
    let (da, db) = (1_000_000_000, 100_000_000);
    let dl = max_mint(p, da, db);
    let (ra, rb) = max_redeem(p, 100_000_000);

    let reports = vec![
        measure("swap, treasury new UTXO", &swap_tx(p, x, -y, SwapOpts::default())),
        measure("swap, treasury borrow", &swap_tx(p, x, -y, SwapOpts { treasury: Treasury::Borrow(777), ..Default::default() })),
        measure("swap, 10 inputs of a 9/10 token", &swap_tx(kr, -ya, xb, SwapOpts { n_utxos: 9, ..Default::default() })),
        measure("deposit", &deposit_tx(p, da, db, dl, p.lp_supply + dl, LiqOpts::default())),
        measure("withdrawal", &withdraw_tx(p, 100_000_000, ra, rb, LiqOpts::default())),
        measure("WKAS wrap", &exchange(500_000_000)),
        measure("WKAS unwrap", &exchange(-500_000_000)),
    ];

    println!(
        "\n| Operation | In | Out | Max sigscript (B) | Max input budget | Compute mass | Transient mass | Storage mass (10 000-sompi dust) | Min dust: storage ≤ 500 000 (block) | Min dust: storage ≤ 100 000 (pre-Toccata standard) |"
    );
    println!("|---|---|---|---|---|---|---|---|---|---|");
    for r in &reports {
        println!(
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            r.name,
            r.inputs,
            r.outputs,
            r.max_sig_script,
            r.max_input_budget,
            r.compute,
            r.transient,
            r.storage_test_dust.map(|m| m.to_string()).unwrap_or("overflow".into()),
            r.min_dust_block.map(|v| format!("{} KAS", v as f64 / 1e8)).unwrap_or("> 50 KAS".into()),
            r.min_dust_standard.map(|v| format!("{} KAS", v as f64 / 1e8)).unwrap_or("> 50 KAS".into()),
        );
    }
    let mut problems = vec![];
    for r in &reports {
        if r.max_sig_script > MAX_SIG_SCRIPT {
            problems.push(format!("{}: signature script {} > {MAX_SIG_SCRIPT}", r.name, r.max_sig_script));
        }
        if r.compute > BLOCK_COMPUTE {
            problems.push(format!("{}: compute mass {} > block limit {BLOCK_COMPUTE}", r.name, r.compute));
        }
        if r.transient > BLOCK_TRANSIENT {
            problems.push(format!("{}: transient mass {} > block limit {BLOCK_TRANSIENT}", r.name, r.transient));
        }
        if r.min_dust_block.is_none() {
            problems.push(format!("{}: storage mass stays above the block limit even with 50 KAS per UTXO", r.name));
        }
    }
    let _ = BLOCK_STORAGE;
    assert!(problems.is_empty(), "network limits exceeded:\n{}", problems.join("\n"));
    println!("✓ NET1: every measured DEX / WKAS transaction fits the Toccata block limits (with an adequate UTXO dust)");
}
