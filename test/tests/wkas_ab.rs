// ============================================================
// Tests A/B — WrappedKaspa (WKAS, 1 WKAS = 1 sompi)
//
// La banque WKAS (covenant WrappedKaspa) :
//   * sa VALEUR contient les KAS qui garantissent les WKAS en circulation ;
//   * elle possède le VAULT WKAS (toute l'offre émise à l'avance à l'init).
//
//   wrap   : X sompi ajoutés à la banque → X WKAS sortent du vault ;
//   unwrap : X WKAS rendus au vault      → X sompi sortent de la banque.
//
//   A — transaction honnête : TOUS les inputs l'acceptent ;
//   B — un seul paramètre faussé : refusée par le contrat attendu SEUL.
// ============================================================

#[path = "dex.rs"]
mod dex;
use dex::*;

const IN_BANK: usize = 0;

/// Vault WKAS : owner = banque, borrow désactivé.
fn wkas_vault(amount: i64) -> Kcc20 {
    Kcc20 { owner: BANK_ID.as_bytes(), owner_scheme: OWNER_COVENANT_ID, ..Kcc20::vault(amount) }
}

fn bank_state(initialized: bool, vault_balance: i64) -> Vec<(&'static str, V)> {
    vec![
        ("initialized", V::Bool(initialized)),
        ("wkas_token_id", V::Bytes(WKAS_ID.as_bytes().to_vec())),
        ("vault_balance", V::Int(vault_balance)),
    ]
}

/// Valeur de la banque : dust + WKAS en circulation.
fn bank_value(vault_balance: i64) -> u64 {
    DUST + (WKAS_TOTAL - vault_balance) as u64
}

#[derive(Default)]
struct Opts {
    /// Variation de la valeur de la banque (par défaut : = WKAS sortis du vault).
    kas_delta: Option<i64>,
    /// La banque n'est pas dans la transaction (vol du vault).
    no_bank: bool,
    /// Vault remplacé par une copie au solde différent.
    fake_vault: Option<i64>,
    /// Vault avec borrow activé.
    vault_borrow: bool,
    /// Deuxième UTXO WKAS possédé par la banque.
    second_vault: Option<i64>,
}

/// Échange de `x` : x > 0 = wrap (x WKAS sortent), x < 0 = unwrap (|x| rentrent).
fn exchange_tx(vault_balance: i64, x: i64, o: Opts) -> Built {
    let d = dex();
    let user = wallet();
    let next_balance = vault_balance - x;
    let kas_delta = o.kas_delta.unwrap_or(x);
    let bank_bc = d.wkas.instance(bank_state(true, vault_balance));
    let next_bc = d.wkas.instance(bank_state(true, next_balance));
    const VAULT_OUT: i64 = 1;

    let mut vault = wkas_vault(o.fake_vault.unwrap_or(vault_balance));
    if o.vault_borrow {
        vault = vault.with_borrow(BORROW_AMOUNT_THRESHOLD);
    }
    let vault_amount = vault.amount;

    let mut inputs = vec![];
    let mut outputs = vec![];
    if !o.no_bank {
        inputs.push(In::Cov {
            bytecode: bank_bc.clone(),
            cov: BANK_ID,
            value: bank_value(vault_balance),
            sigscript: d.wkas.decl_sigscript("exchange", vec![V::Array(vec![obj(bank_state(true, next_balance))]), V::Int(VAULT_OUT)], &bank_bc),
        });
        outputs.push(Out::Cov { bytecode: next_bc, cov: BANK_ID, auth: 0, value: (bank_value(vault_balance) as i64 + kas_delta) as u64 });
    }
    inputs.push(In::Vault { state: vault, token: WKAS_ID });
    outputs.push(Out::Token { state: wkas_vault(next_balance), token: WKAS_ID });

    // WKAS de l'utilisateur.
    let mut user_wkas_out = x.max(0) + (vault_amount - vault_balance);
    if x < 0 {
        inputs.push(In::Signed { state: Kcc20::p2pk(&user.pk, -x), token: WKAS_ID, kp: user.kp });
    }
    if let Some(a) = o.second_vault {
        inputs.push(In::Vault { state: wkas_vault(a), token: WKAS_ID });
        user_wkas_out += a;
    }
    if user_wkas_out > 0 {
        outputs.push(Out::Token { state: Kcc20::p2pk(&user.pk, user_wkas_out), token: WKAS_ID });
    }
    // KAS de l'utilisateur.
    inputs.push(In::Wallet { value: kas_delta.max(0) as u64 + 1_000_000 });
    if kas_delta < 0 {
        outputs.push(Out::Plain { value: (-kas_delta) as u64 });
    }
    build(inputs, outputs)
}

/// Pool de référence : 1 000 KAS déjà wrappés.
const CIRCULATING: i64 = 100_000_000_000;
fn balance() -> i64 {
    WKAS_TOTAL - CIRCULATING
}
const X: i64 = 500_000_000; // 5 KAS

// ══════════════════════════════════════════════════════════════
// W1. Init
// ══════════════════════════════════════════════════════════════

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

fn init_tx(already: bool, pm_remaining: i64) -> Built {
    let d = dex();
    let bank_bc = d.wkas.instance(bank_state(already, WKAS_TOTAL));
    let next_bc = d.wkas.instance(bank_state(true, WKAS_TOTAL));
    let pm_bc = d.pm.instance(pm_state(pm_remaining, pm_remaining));
    let pm_next = d.pm.instance(pm_state(pm_remaining - WKAS_TOTAL, pm_remaining));
    let vault = wkas_vault(WKAS_TOTAL);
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
            Out::Cov { bytecode: next_bc, cov: BANK_ID, auth: 0, value: DUST },
            Out::Cov { bytecode: pm_next, cov: WKAS_ID, auth: 1, value: DUST },
            Out::Cov { bytecode: vault.bytecode(), cov: WKAS_ID, auth: 1, value: DUST },
        ],
    )
}

#[test]
fn w1a_init() {
    assert_ok(&init_tx(false, WKAS_TOTAL), "W1A init");
    println!("✓ W1A : init — {WKAS_TOTAL} WKAS mintés dans le vault de la banque, PublicMint vidé");
}

#[test]
fn w1b_init_publicmint_not_emptied() {
    let b = init_tx(false, WKAS_TOTAL + 1_000);
    assert_rejected_only_by(&b, IN_BANK, "W1B PublicMint non vidé");
    println!("✓ W1B : il resterait des WKAS mintables → refusé par WrappedKaspa");
}

#[test]
fn w1c_init_twice() {
    assert_rejected_only_by(&init_tx(true, WKAS_TOTAL), IN_BANK, "W1C double init");
    println!("✓ W1C : deuxième init → refusé par WrappedKaspa");
}

// ══════════════════════════════════════════════════════════════
// W2. Wrap
// ══════════════════════════════════════════════════════════════

#[test]
fn w2a_wrap() {
    assert_ok(&exchange_tx(balance(), X, Opts::default()), "W2A wrap");
    println!("✓ W2A : wrap — 5 KAS ajoutés à la banque, 5·10⁸ WKAS reçus");
}

#[test]
fn w2b_wrap_one_too_many() {
    // 5 KAS déposés, mais 1 WKAS de plus réclamé.
    let b = exchange_tx(balance(), X + 1, Opts { kas_delta: Some(X), ..Default::default() });
    assert_rejected_only_by(&b, IN_BANK, "W2B wrap +1");
    println!("✓ W2B : 1 WKAS de plus que les KAS déposés → refusé par WrappedKaspa");
}

#[test]
fn w2c_wrap_first_ever() {
    // Tout premier wrap : le vault contient toute l'offre.
    assert_ok(&exchange_tx(WKAS_TOTAL, X, Opts::default()), "W2C premier wrap");
    println!("✓ W2C : premier wrap sur une banque fraîchement initialisée");
}

// ══════════════════════════════════════════════════════════════
// W3. Unwrap
// ══════════════════════════════════════════════════════════════

#[test]
fn w3a_unwrap() {
    assert_ok(&exchange_tx(balance(), -X, Opts::default()), "W3A unwrap");
    println!("✓ W3A : unwrap — 5·10⁸ WKAS rendus au vault, 5 KAS récupérés");
}

#[test]
fn w3b_unwrap_one_sompi_too_many() {
    let b = exchange_tx(balance(), -X, Opts { kas_delta: Some(-X - 1), ..Default::default() });
    assert_rejected_only_by(&b, IN_BANK, "W3B unwrap +1");
    println!("✓ W3B : 1 sompi de plus que les WKAS rendus → refusé par WrappedKaspa");
}

#[test]
fn w3c_unwrap_everything() {
    // Tous les WKAS en circulation sont rendus : la banque retombe à son dust.
    let b = exchange_tx(balance(), -CIRCULATING, Opts::default());
    assert_ok(&b, "W3C unwrap total");
    println!("✓ W3C : unwrap de tous les WKAS en circulation, la banque retombe à son dust initial");
}

// ══════════════════════════════════════════════════════════════
// W4. Attaques
// ══════════════════════════════════════════════════════════════

#[test]
fn w4b_noop_exchange() {
    assert_rejected_only_by(&exchange_tx(balance(), 0, Opts::default()), IN_BANK, "W4B échange nul");
    println!("✓ W4B : échange qui ne change rien → refusé par WrappedKaspa (anti-blocage)");
}

#[test]
fn w5b_steal_vault_without_bank() {
    // Le vault est possédé par la banque : sans elle, KCC20 refuse de le libérer.
    let b = exchange_tx(balance(), X, Opts { no_bank: true, kas_delta: Some(0), ..Default::default() });
    assert_rejected_only_by(&b, 0, "W5B vol du vault");
    println!("✓ W5B : vider le vault WKAS sans la banque → refusé par le token (vault)");
}

#[test]
fn w6b_fake_vault() {
    let b = exchange_tx(balance(), X, Opts { fake_vault: Some(balance() + 1), ..Default::default() });
    assert_rejected_only_by(&b, IN_BANK, "W6B faux vault");
    println!("✓ W6B : copie du vault au solde ≠ vault_balance → refusé par WrappedKaspa");
}

#[test]
fn w7b_vault_borrow_enabled() {
    let b = exchange_tx(balance(), X, Opts { vault_borrow: true, ..Default::default() });
    assert_rejected_only_by(&b, IN_BANK, "W7B vault borrow");
    println!("✓ W7B : vault avec borrow activé → refusé par WrappedKaspa");
}

#[test]
fn w8b_second_vault() {
    let b = exchange_tx(balance(), X, Opts { second_vault: Some(1_000), ..Default::default() });
    assert_rejected_only_by(&b, IN_BANK, "W8B deux vaults");
    println!("✓ W8B : deux UTXOs WKAS possédés par la banque → refusé par WrappedKaspa");
}

#[test]
fn w8c_second_vault_exact_copy() {
    // Une copie au solde EXACT placée après le vrai vault : sans le contrôle
    // « exactement un vault », la banque validerait la copie et le vrai vault
    // serait libéré sans contrôle.
    let b = exchange_tx(balance(), X, Opts { second_vault: Some(balance()), ..Default::default() });
    assert_rejected_only_by(&b, IN_BANK, "W8C copie exacte");
    println!("✓ W8C : copie du vault au solde exact en plus du vrai → refusé par WrappedKaspa");
}
