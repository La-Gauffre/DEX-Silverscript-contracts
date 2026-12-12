// ============================================================
// AccessControlSecurity — privileged and one-time paths
//
// There is NO admin, owner, pause, rescue or upgrade function in the
// protocol (KX7 checks the entrypoint lists). The only "privileged" moments
// are the one-time `init` of DexAmm and of WrappedKaspa, which anyone can
// submit. These tests check that an attacker submitting `init` cannot change
// the committed configuration (treasury, tokens, modules) nor redirect the
// LP / WKAS supply, and that modules cannot be spent without their AMM.
// ============================================================

#[path = "dex.rs"]
mod dex;
use dex::*;

use kaspa_consensus_core::Hash;

const IN_PM: usize = 1;
const ATTACKER: [u8; 32] = [0x66; 32];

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

#[derive(Clone, Copy)]
struct InitAttack {
    /// Configuration committed at creation (prev.config_hash).
    committed: Config,
    /// Configuration passed as the `init` argument.
    arg: Config,
    /// Treasury written into the NEW configuration.
    new_treasury: [u8; 32],
    /// Swap the swap / deposit module hashes passed as arguments.
    swap_module_hashes: bool,
    /// `remaining` of the LP PublicMint when `init` runs (default lp_total).
    pm_remaining: i64,
    /// Pre-minted LP supply (default LP_TOTAL = 2^62 − 1).
    lp_total: i64,
}

impl Default for InitAttack {
    fn default() -> Self {
        let c = Config::unlinked();
        InitAttack { committed: c, arg: c, new_treasury: c.treasury_owner, swap_module_hashes: false, pm_remaining: LP_TOTAL, lp_total: LP_TOTAL }
    }
}

fn amm_init(a: InitAttack) -> Built {
    let d = dex();
    let sw_bc = module_bytecode(&d.swap, AMM_ID);
    let dep_bc = module_bytecode(&d.deposit, AMM_ID);
    let wd_bc = module_bytecode(&d.withdraw, AMM_ID);
    let sw_id = genesis_id(2, 1, DUST, &sw_bc);
    let dep_id = genesis_id(3, 2, DUST, &dep_bc);
    let wd_id = genesis_id(4, 3, DUST, &wd_bc);

    let prev = Pool { cfg: a.committed, lp_vault: a.lp_total, ..Pool::fresh() };
    let next = Pool {
        cfg: Config { swap_id: sw_id, deposit_id: dep_id, withdraw_id: wd_id, treasury_owner: a.new_treasury, ..a.arg },
        ..prev
    };
    let amm_bc = prev.amm_bytecode();
    let lp_vault = Kcc20::vault(a.lp_total);
    let (h_sw, h_dep) = if a.swap_module_hashes { (d.deposit.hash, d.swap.hash) } else { (d.swap.hash, d.deposit.hash) };
    let args = vec![
        V::Array(vec![next.amm_value()]),
        a.arg.value(),
        V::Int(1),
        V::Int(2),
        V::Int(3),
        V::Int(IN_PM as i64),
        V::Bytes(h_sw.to_vec()),
        V::Bytes(h_dep.to_vec()),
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
    let pm_bc = d.pm.instance(pm_state(a.pm_remaining, a.lp_total));
    let mint_args = vec![lp_vault.next_state(), V::Bytes(d.kcc20.pre.clone()), V::Bytes(d.kcc20.suf.clone())];
    build(
        vec![
            In::Cov { bytecode: amm_bc.clone(), cov: AMM_ID, value: DUST, sigscript: d.amm.decl_sigscript("init", args, &amm_bc) },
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
            Out::Cov { bytecode: d.pm.instance(pm_state(a.pm_remaining - a.lp_total, a.lp_total)), cov: LP_ID, auth: IN_PM as u16, value: DUST },
            Out::Cov { bytecode: lp_vault.bytecode(), cov: LP_ID, auth: IN_PM as u16, value: DUST },
        ],
    )
}

#[test]
fn ac0_honest_init() {
    assert_ok(&amm_init(InitAttack::default()), "AC0");
    println!("✓ AC0: honest DexAmm.init accepted (control)");
}

#[test]
fn ac1_init_with_attacker_treasury_argument() {
    // The attacker submits `init` with a configuration argument naming
    // their own treasury: it does not match the committed config_hash.
    let c = Config::unlinked();
    let forged = Config { treasury_owner: ATTACKER, ..c };
    let b = amm_init(InitAttack { arg: forged, new_treasury: ATTACKER, ..Default::default() });
    assert_rejected_only_by(&b, IN_AMM, "AC1");
    println!("✓ AC1: init with the attacker's treasury as argument → refused by DexAmm");
}

#[test]
fn ac2_init_rewrites_the_treasury() {
    // Correct argument, but the NEW configuration commits another treasury.
    let b = amm_init(InitAttack { new_treasury: ATTACKER, ..Default::default() });
    assert_rejected_only_by(&b, IN_AMM, "AC2");
    println!("✓ AC2: init that rewrites the treasury in the new configuration → refused by DexAmm");
}

#[test]
fn ac3_init_with_swapped_module_templates() {
    // Module template hashes passed in the wrong order: their commitment
    // does not match modules_hash.
    let b = amm_init(InitAttack { swap_module_hashes: true, ..Default::default() });
    assert_rejected_only_by(&b, IN_AMM, "AC3");
    println!("✓ AC3: init with swapped module templates → refused by DexAmm");
}

#[test]
fn ac4_lp_token_equal_to_token_b() {
    let c = Config { lp_token_id: TOKEN_B, ..Config::unlinked() };
    let b = amm_init(InitAttack { committed: c, arg: c, ..Default::default() });
    assert!(b.run(IN_AMM).is_err(), "AC4: DexAmm must refuse");
    println!("✓ AC4: pool whose LP token is token B → refused by DexAmm");
}

// ══════════════════════════════════════════════════════════════
// Modules spent without their AMM
// ══════════════════════════════════════════════════════════════

fn module_alone(t: &Tmpl, cov: Hash, func: &str) -> Built {
    let cfg = Config::linked();
    let bc = module_bytecode(t, AMM_ID);
    let mut args = vec![V::Array(vec![module_state()]), cfg.value()];
    args.extend(match func {
        // next_reserve_a, next_reserve_b, vault_a_out, vault_b_out,
        // treasury_out, treasury_in, treasury_paid
        "swap" => vec![V::Int(1), V::Int(1), V::Int(0), V::Int(0), V::Int(0), V::Int(-1), V::Int(0)],
        // next_reserve_a, next_reserve_b, next_lp_vault, next_lp_supply
        _ => vec![V::Int(1), V::Int(1), V::Int(1), V::Int(1)],
    });
    args.extend(token_lens(&cfg));
    build(
        vec![In::Cov { bytecode: bc.clone(), cov, value: DUST, sigscript: t.decl_sigscript(func, args, &bc) }, In::Wallet { value: 1_000_000 }],
        vec![Out::Cov { bytecode: bc, cov, auth: 0, value: DUST }, Out::Plain { value: 999_000 }],
    )
}

#[test]
fn ac5_modules_cannot_be_spent_without_their_amm() {
    let d = dex();
    for (t, cov, f) in [(&d.swap, SWAP_ID, "swap"), (&d.deposit, DEPOSIT_ID, "deposit"), (&d.withdraw, WITHDRAW_ID, "withdraw")] {
        assert_rejected_only_by(&module_alone(t, cov, f), 0, f);
    }
    println!("✓ AC5: DexSwap, DexDeposit and DexWithdraw spent without their AMM → each refused");
}

// ══════════════════════════════════════════════════════════════
// WrappedKaspa init
// ══════════════════════════════════════════════════════════════

fn bank_state(initialized: bool, bal: i64) -> Vec<(&'static str, V)> {
    vec![
        ("initialized", V::Bool(initialized)),
        ("wkas_token_id", V::Bytes(WKAS_ID.as_bytes().to_vec())),
        ("vault_balance", V::Int(bal)),
    ]
}

fn wkas_init(vault_owner: Option<[u8; 32]>) -> Built {
    let d = dex();
    let bank_bc = d.wkas.instance(bank_state(false, WKAS_TOTAL));
    let vault = match vault_owner {
        Some(o) => Kcc20::p2pk(&o, WKAS_TOTAL),
        None => Kcc20::owned_by(BANK_ID, WKAS_TOTAL),
    };
    let pm_bc = d.pm.instance(pm_state(WKAS_TOTAL, WKAS_TOTAL));
    build(
        vec![
            In::Cov {
                bytecode: bank_bc.clone(),
                cov: BANK_ID,
                value: DUST,
                sigscript: d.wkas.decl_sigscript(
                    "init",
                    vec![
                        V::Array(vec![obj(bank_state(true, WKAS_TOTAL))]),
                        V::Int(1),
                        V::Bytes(d.kcc20.pre.clone()),
                        V::Bytes(d.kcc20.suf.clone()),
                    ],
                    &bank_bc,
                ),
            },
            In::Cov {
                bytecode: pm_bc.clone(),
                cov: WKAS_ID,
                value: DUST,
                sigscript: d.pm.entry_sigscript(
                    "mint",
                    vec![vault.next_state(), V::Bytes(d.kcc20.pre.clone()), V::Bytes(d.kcc20.suf.clone())],
                    &pm_bc,
                ),
            },
            In::Wallet { value: 1_000_000 },
        ],
        vec![
            Out::Cov { bytecode: d.wkas.instance(bank_state(true, WKAS_TOTAL)), cov: BANK_ID, auth: 0, value: DUST },
            Out::Cov { bytecode: d.pm.instance(pm_state(0, WKAS_TOTAL)), cov: WKAS_ID, auth: 1, value: DUST },
            Out::Cov { bytecode: vault.bytecode(), cov: WKAS_ID, auth: 1, value: DUST },
        ],
    )
}

#[test]
fn ac6_wkas_init_into_attacker_vault() {
    // The whole WKAS supply minted to the attacker instead of the bank vault.
    assert_ok(&wkas_init(None), "AC6 control");
    assert_rejected_only_by(&wkas_init(Some(ATTACKER)), 0, "AC6");
    println!("✓ AC6: WKAS init minting the supply to the attacker → refused by WrappedKaspa (honest init accepted)");
}

#[test]
fn ac7_wkas_exchange_before_init() {
    // A bank that was never initialized cannot release WKAS.
    let d = dex();
    let user = wallet();
    let bal = WKAS_TOTAL;
    let bank_bc = d.wkas.instance(bank_state(false, bal));
    let x = 1_000;
    let b = build(
        vec![
            In::Cov {
                bytecode: bank_bc.clone(),
                cov: BANK_ID,
                value: DUST,
                sigscript: d.wkas.decl_sigscript("exchange", vec![V::Array(vec![obj(bank_state(false, bal - x))]), V::Int(1)], &bank_bc),
            },
            In::Vault { state: Kcc20::owned_by(BANK_ID, bal), token: WKAS_ID },
            In::Wallet { value: 1_000_000 },
        ],
        vec![
            Out::Cov { bytecode: d.wkas.instance(bank_state(false, bal - x)), cov: BANK_ID, auth: 0, value: DUST + x as u64 },
            Out::Token { state: Kcc20::owned_by(BANK_ID, bal - x), token: WKAS_ID },
            Out::Token { state: Kcc20::p2pk(&user.pk, x), token: WKAS_ID },
        ],
    );
    assert_rejected_only_by(&b, 0, "AC7");
    let _ = Hash::from_bytes([0; 32]);
    println!("✓ AC7: exchange on a non-initialized bank → refused by WrappedKaspa");
}

#[test]
fn ac8_f2_public_split_before_init_blocks_the_pool() {
    // FINDING F2 (LOW, denial of service). The LP PublicMint is public:
    // anyone can `split` it before DexAmm.init runs. Step 1 shows the split
    // is accepted without any signature; step 2 shows that init then fails
    // (the PublicMint no longer holds lp_total). No funds are lost; the pool
    // must be redeployed with a new LP token.
    let d = dex();
    let attacker = wallet();
    let take = LP_TOTAL / 4;
    let pm_bc = d.pm.instance(pm_state(LP_TOTAL, LP_TOTAL));
    let split = build(
        vec![In::Cov {
            bytecode: pm_bc.clone(),
            cov: LP_ID,
            value: DUST,
            sigscript: d.pm.entry_sigscript("split", vec![V::Int(take), V::Bytes(attacker.pk.clone())], &pm_bc),
        }],
        vec![
            Out::Cov { bytecode: d.pm.instance(pm_state(LP_TOTAL - take, LP_TOTAL)), cov: LP_ID, auth: 0, value: DUST },
            Out::Cov {
                bytecode: d.pm.instance(vec![
                    ("gen__kcc20_template", V::Bytes(d.kcc20.hash.to_vec())),
                    ("gen__public_mint_template", V::Bytes(d.pm.hash.to_vec())),
                    ("remaining", V::Int(take)),
                    ("mint_amount", V::Int(LP_TOTAL)),
                    ("owner", V::Bytes(attacker.pk.clone())),
                    ("extension_commitment", V::Bytes(EXT.to_vec())),
                ]),
                cov: LP_ID,
                auth: 0,
                value: DUST,
            },
        ],
    );
    assert_ok(&split, "AC8 public split");
    let b = amm_init(InitAttack { pm_remaining: LP_TOTAL - take, ..Default::default() });
    assert!(b.run(IN_AMM).is_err(), "AC8: init after a split must be refused");
    println!("✓ AC8 (F2): anyone can split the LP PublicMint before init (accepted, no signature); init is then refused → pool blocked");
}

#[test]
fn ac9_f4_init_refuses_a_small_lp_supply() {
    // F4 fix: a pool whose pre-minted LP supply is below 2^62 − 1 could run
    // out of LP and stop accepting deposits; init refuses it.
    let small = 1_000_000_000_000_000;
    let b = amm_init(InitAttack { lp_total: small, pm_remaining: small, ..Default::default() });
    assert_rejected_only_by(&b, IN_AMM, "AC9");
    println!("✓ AC9 (F4): init with lp_total = 10^15 < 2^62 − 1 → refused by DexAmm");
}
