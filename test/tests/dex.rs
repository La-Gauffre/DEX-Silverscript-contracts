// ============================================================
// dex.rs — harnais VM des tests du DEX
//
// Compile les contrats de DEX/contrats/ et le token DEX/kcc20.sil, construit
// de VRAIES transactions (tous les inputs sont exécutés sur la VM, token
// compris) avec PLUSIEURS tokens par transaction (token échangé + LP token),
// chacun avec son propre leader KCC20.
//
// Les états arbitraires (AMM initialisé, vaults, …) sont produits en
// réencodant la zone d'état du bytecode compilé :
//     bytecode = préfixe ‖ encode(état) ‖ suffixe
// ============================================================

#![allow(dead_code)]

use kaspa_consensus_core::Hash;
use kaspa_consensus_core::hashing::sighash::{SigHashReusedValuesUnsync, calc_schnorr_signature_hash};
use kaspa_consensus_core::hashing::sighash_type::{SIG_HASH_ALL, SigHashType};
use kaspa_consensus_core::tx::{
    CovenantBinding, MutableTransaction, PopulatedTransaction, ScriptPublicKey, Transaction, TransactionId, TransactionInput,
    TransactionOutpoint, TransactionOutput, UtxoEntry, VerifiableTransaction,
};
use kaspa_txscript::caches::Cache;
use kaspa_txscript::covenants::CovenantsContext;
use kaspa_txscript::script_builder::ScriptBuilder;
use kaspa_txscript::{EngineCtx, EngineFlags, TxScriptEngine, pay_to_script_hash_script};
use kaspa_txscript_errors::TxScriptError;
use rand::{RngCore, thread_rng};
use secp256k1::{Keypair, Secp256k1, SecretKey};
use silverscript_abi::{
    ArtifactValue, SilAbiArtifact, SilContractArtifact, encode_contract_covenant_decl_sig_script, encode_contract_entry_sig_script,
    encode_runtime_state_script,
};
use silverscript_lang::compiler::{CompileOptions, compile_to_sil_abi_artifact_with_options};
use std::collections::BTreeMap;
use std::sync::OnceLock;

pub use silverscript_abi::ArtifactValue as V;

// ══════════════════════════════════════════════════════════════
// Constantes
// ══════════════════════════════════════════════════════════════

pub const AMM_ID: Hash = Hash::from_bytes(*b"AMM_AMM_AMM_AMM_AMM_AMM_AMM_AMM_");
pub const DEPOSIT_ID: Hash = Hash::from_bytes(*b"DEPOSIT_DEPOSIT_DEPOSIT_DEPOSIT_");
pub const WITHDRAW_ID: Hash = Hash::from_bytes(*b"WITHDRAW_WITHDRAW_WITHDRAW_WITHD");
pub const TOKEN_A: Hash = Hash::from_bytes(*b"TOKEN_A_TOKEN_A_TOKEN_A_TOKEN_A_");
pub const TOKEN_B: Hash = Hash::from_bytes(*b"TOKEN_B_TOKEN_B_TOKEN_B_TOKEN_B_");
pub const LP_ID: Hash = Hash::from_bytes(*b"LPTOKEN_LPTOKEN_LPTOKEN_LPTOKEN_");
pub const ZERO_ID: Hash = Hash::from_bytes([0; 32]);
pub const WKAS_ID: Hash = Hash::from_bytes(*b"WKAS_TOKEN_WKAS_TOKEN_WKAS_TOKEN");
pub const BANK_ID: Hash = Hash::from_bytes(*b"WKAS_BANK_WKAS_BANK_WKAS_BANK_WK");
/// Offre totale de WKAS (1 WKAS = 1 sompi), au-dessus de l'offre de KAS.
pub const WKAS_TOTAL: i64 = 2_900_000_000_000_000_000;
pub const SWAP_ID: Hash = Hash::from_bytes(*b"SWAP_SWAP_SWAP_SWAP_SWAP_SWAP_SW");

pub const OWNER_P2PK_SCHNORR: u8 = 0x00;
pub const OWNER_COVENANT_ID: u8 = 0x04;
pub const BORROW_DISABLED: u8 = 0x00;
pub const PATH_NORMAL: u8 = 0x00;
pub const PATH_BORROW: u8 = 0x01;
pub const BORROW_AMOUNT_THRESHOLD: u8 = 0x01;

/// Frais LP d'un swap : 0,5 % du token entrant.
pub const FEE_BPS: i64 = 50;
/// Frais de trésorerie d'un swap : 0,3 % du token entrant, en plus des frais LP.
pub const TREASURY_BPS: i64 = 30;
/// Owner KCC20 de la trésorerie de test (clé P2PK fixe).
pub const TREASURY_OWNER: [u8; 32] = [0x7E; 32];
pub const MIN_LIQUIDITY: i64 = 1_000;
/// Offre totale du LP token, émise à l'avance dans le vault LP.
/// = 2^62 − 1, the minimum DexAmm.init accepts (audit finding F4).
pub const LP_TOTAL: i64 = 4_611_686_018_427_387_903;
/// Dust KAS des UTXOs token et des covenants.
pub const DUST: u64 = 10_000;
pub const EXT: [u8; 32] = [0xE7; 32];

// ══════════════════════════════════════════════════════════════
// Sources et compilation
// ══════════════════════════════════════════════════════════════

/// Reads a DEX source file. `DEX_SRC_DIR` (optional) points at another copy
/// of the DEX directory (used by the mutation-testing tool, which mutates a
/// copy and never the real contracts).
fn dex_file(rel: &str) -> String {
    let root = std::env::var("DEX_SRC_DIR").unwrap_or_else(|_| format!("{}/..", env!("CARGO_MANIFEST_DIR")));
    let p = format!("{root}/{rel}");
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("cannot read {p}: {e}"))
}

pub fn compile(src: &str, args: &[ArtifactValue]) -> SilAbiArtifact {
    compile_to_sil_abi_artifact_with_options(src, args, CompileOptions::default()).unwrap_or_else(|e| panic!("compile error: {e}"))
}

pub fn contract(a: &SilAbiArtifact) -> &SilContractArtifact {
    a.contracts.values().next().expect("one contract")
}

/// Un contrat compilé, réutilisable pour n'importe quel état.
#[derive(Clone)]
pub struct Tmpl {
    pub artifact: SilAbiArtifact,
    pub pre: Vec<u8>,
    pub suf: Vec<u8>,
    pub hash: [u8; 32],
}

impl Tmpl {
    pub fn new(artifact: SilAbiArtifact) -> Self {
        let c = contract(&artifact);
        let bc = &c.compiled.bytecode;
        let (o, l) = (c.compiled.state_span.offset, c.compiled.state_span.len);
        let pre = bc[..o].to_vec();
        let suf = bc[o + l..].to_vec();
        let hash = c.compiled.template_hash;
        Tmpl { artifact, pre, suf, hash }
    }

    /// Bytecode de ce template pour un état donné (champ → valeur).
    pub fn instance(&self, state: Vec<(&str, ArtifactValue)>) -> Vec<u8> {
        let values: BTreeMap<String, ArtifactValue> = state.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
        let st = encode_runtime_state_script(&self.artifact, &contract(&self.artifact).runtime_state, &values)
            .unwrap_or_else(|e| panic!("encode state: {e}"));
        [self.pre.clone(), st, self.suf.clone()].concat()
    }

    pub fn ctor_tail(&self) -> Vec<ArtifactValue> {
        vec![V::Int(self.pre.len() as i64), V::Int(self.suf.len() as i64), V::Bytes(self.hash.to_vec())]
    }

    fn name(&self) -> String {
        self.artifact.contracts.keys().next().unwrap().clone()
    }

    /// Sigscript d'une déclaration de covenant (leader), redeem = `bytecode`.
    pub fn decl_sigscript(&self, func: &str, args: Vec<ArtifactValue>, bytecode: &[u8]) -> Vec<u8> {
        let mut s = encode_contract_covenant_decl_sig_script(&self.artifact, &self.name(), func, true, &args)
            .unwrap_or_else(|e| panic!("encode {func}: {e}"));
        s.extend(push_redeem(bytecode));
        s
    }

    /// Sigscript d'un entrypoint explicite (`transfer`, …), redeem = `bytecode`.
    pub fn entry_sigscript(&self, entry: &str, args: Vec<ArtifactValue>, bytecode: &[u8]) -> Vec<u8> {
        let mut s = encode_contract_entry_sig_script(&self.artifact, &self.name(), entry, &args)
            .unwrap_or_else(|e| panic!("encode {entry}: {e}"));
        s.extend(push_redeem(bytecode));
        s
    }
}

pub fn push_redeem(bytecode: &[u8]) -> Vec<u8> {
    ScriptBuilder::with_flags(EngineFlags { covenants_enabled: true, ..Default::default() })
        .add_data(bytecode)
        .expect("push redeem")
        .drain()
}

pub fn p2sh(bytecode: &[u8]) -> ScriptPublicKey {
    pay_to_script_hash_script(bytecode)
}

// ══════════════════════════════════════════════════════════════
// Le DEX compilé (une seule fois)
// ══════════════════════════════════════════════════════════════

pub struct Dex {
    /// Token de type 2 délégués / 3 sorties (DEX/kcc20.sil) : A, B et LP par défaut.
    pub kcc20: Tmpl,
    /// Token KaspaRocket : 9 délégués / 10 sorties (KaspaRocket-Silverscript-Contract/kcc20.sil).
    pub kcc20_kr: Tmpl,
    /// Variante de test, 20 délégués / 20 sorties : plus permissive que le DEX
    /// (MAX_KCC20_SCAN = 10), pour isoler la limite propre au DEX.
    pub kcc20_big: Tmpl,
    /// Token malveillant (sans conservation), pour les tests de sécurité.
    pub kcc20_evil: Tmpl,
    pub pm: Tmpl,
    pub amm: Tmpl,
    pub swap: Tmpl,
    /// Banque du Wrapped Kaspa (WKAS), token de type Std.
    pub wkas: Tmpl,
    pub deposit: Tmpl,
    pub withdraw: Tmpl,
}

fn kcc20_ctor() -> Vec<ArtifactValue> {
    vec![
        V::Bytes(vec![0; 32]),
        V::Int(1),
        V::Bytes(vec![7; 32]),
        V::Byte(OWNER_P2PK_SCHNORR),
        V::Byte(BORROW_DISABLED),
        V::Bytes(vec![0; 32]),
        V::Bytes(EXT.to_vec()),
    ]
}

/// Token KaspaRocket (9 délégués / 10 sorties), même structure d'état.
fn kr_kcc20_src() -> String {
    dex_file("../KaspaRocket-Silverscript-Contract/kcc20.sil")
}

/// Variante 20 délégués / 20 sorties de DEX/kcc20.sil : mêmes modifications
/// que celles qui distinguent les types officiels (constantes, bornes des
/// boucles), puis recalcul de la constante générée `gen__const_kcc20_suffix_len`
/// (la longueur du suffixe change avec le code).
fn big_kcc20_src() -> String {
    let src = dex_file("kcc20.sil")
        .replace("int constant MAX_DELEGATES = 2;", "int constant MAX_DELEGATES = 20;")
        .replace("int constant MAX_TOKEN_OUTPUTS = 3;", "int constant MAX_TOKEN_OUTPUTS = 20;")
        .replace("require(gen__delegates_count <= 2);", "require(gen__delegates_count <= 20);")
        .replace("for (gen__delegates_position, 0, gen__delegates_count, 2)", "for (gen__delegates_position, 0, gen__delegates_count, 20)")
        .replace("require(gen__next_outputs_output_count <= 3);", "require(gen__next_outputs_output_count <= 20);")
        .replace(
            "for (gen__next_outputs_output_position, 0, gen__next_outputs_output_count, 3)",
            "for (gen__next_outputs_output_position, 0, gen__next_outputs_output_count, 20)",
        );
    assert!(src.contains("MAX_DELEGATES = 20") && src.contains("count, 20)"), "variante 20/20 non appliquée");
    fix_suffix_len(src)
}

/// Token MALVEILLANT : DEX/kcc20.sil sans `require(output_total == input_total)`.
fn evil_kcc20_src() -> String {
    let src = dex_file("kcc20.sil");
    assert!(src.contains("require(output_total == input_total);"));
    fix_suffix_len(src.replace("require(output_total == input_total);", "// conservation removed (malicious test token)"))
}

/// Recalcule la constante générée `gen__const_kcc20_suffix_len` d'une variante.
fn fix_suffix_len(src: String) -> String {
    let pat = "gen__const_kcc20_suffix_len = byte[4](0x";
    let i = src.find(pat).expect("constante de suffixe") + pat.len();
    // Point fixe : la constante a une taille fixe (byte[4]), une passe suffit.
    let suf = Tmpl::new(compile(&src, &kcc20_ctor())).suf.len() as u32;
    let hex: String = suf.to_le_bytes().iter().map(|b| format!("{b:02x}")).collect();
    let fixed = format!("{}{}{}", &src[..i], hex, &src[i + 8..]);
    assert_eq!(Tmpl::new(compile(&fixed, &kcc20_ctor())).suf.len() as u32, suf);
    fixed
}

pub fn dex() -> &'static Dex {
    static D: OnceLock<Dex> = OnceLock::new();
    D.get_or_init(|| {
        // Token : même type 2/3 pour A, B et le LP token (covenant ids distincts).
        let kcc20 = Tmpl::new(compile(
            &dex_file("kcc20.sil"),
            &[
                V::Bytes(vec![0; 32]),
                V::Int(1),
                V::Bytes(vec![7; 32]),
                V::Byte(OWNER_P2PK_SCHNORR),
                V::Byte(BORROW_DISABLED),
                V::Bytes(vec![0; 32]),
                V::Bytes(EXT.to_vec()),
            ],
        ));
        let kcc20_kr = Tmpl::new(compile(&kr_kcc20_src(), &kcc20_ctor()));
        let kcc20_big = Tmpl::new(compile(&big_kcc20_src(), &kcc20_ctor()));
        let kcc20_evil = Tmpl::new(compile(&evil_kcc20_src(), &kcc20_ctor()));

        // PublicMint du LP : utilisé par `init`.
        let pm = Tmpl::new(compile(
            &dex_file("mint.sil"),
            &[V::Bytes(vec![0; 32]), V::Bytes(vec![0; 32]), V::Int(1), V::Int(1), V::Bytes(vec![1; 32]), V::Bytes(EXT.to_vec())],
        ));

        // AMM : paramètres communs (LP, PublicMint) + état factice.
        let mut amm_args = kcc20.ctor_tail(); // template du LP token
        amm_args.extend(pm.ctor_tail());
        amm_args.push(V::Bytes(vec![0; 32])); // init_config_hash (réencodé ensuite)
        amm_args.push(V::Int(LP_TOTAL));
        let amm = Tmpl::new(compile(&dex_file("contrats/DexAmm.sil"), &amm_args));

        // Modules : template de l'AMM + template du LP, compilés dans le code.
        let mut mod_args = amm.ctor_tail();
        mod_args.extend(kcc20.ctor_tail());
        mod_args.push(V::Bytes(AMM_ID.as_bytes().to_vec()));
        let deposit = Tmpl::new(compile(&dex_file("contrats/DexDeposit.sil"), &mod_args));
        let withdraw = Tmpl::new(compile(&dex_file("contrats/DexWithdraw.sil"), &mod_args));

        // DexSwap : template de l'AMM + frais LP + frais de trésorerie.
        let mut swap_args = amm.ctor_tail();
        swap_args.extend(vec![V::Int(FEE_BPS), V::Int(TREASURY_BPS), V::Bytes(AMM_ID.as_bytes().to_vec())]);
        let swap = Tmpl::new(compile(&dex_file("contrats/DexSwap.sil"), &swap_args));

        // Wrapped Kaspa : templates du token WKAS (Std) et de son PublicMint.
        let mut wkas_args = kcc20.ctor_tail();
        wkas_args.extend(pm.ctor_tail());
        wkas_args.extend(vec![V::Bytes(WKAS_ID.as_bytes().to_vec()), V::Int(WKAS_TOTAL)]);
        let wkas = Tmpl::new(compile(&dex_file("contrats/WrappedKaspa.sil"), &wkas_args));

        Dex { kcc20, kcc20_kr, kcc20_big, kcc20_evil, pm, amm, swap, wkas, deposit, withdraw }
    })
}

// ══════════════════════════════════════════════════════════════
// États
// ══════════════════════════════════════════════════════════════

/// Configuration figée d'un pool (struct `Config` de DexAmm).
#[derive(Clone, Copy, Debug)]
pub struct Config {
    pub token_a_id: Hash,
    pub token_b_id: Hash,
    pub lp_token_id: Hash,
    pub swap_id: Hash,
    pub deposit_id: Hash,
    pub withdraw_id: Hash,
    pub token_a_hash: [u8; 32],
    pub token_b_hash: [u8; 32],
    pub modules_hash: [u8; 32],
    pub treasury_owner: [u8; 32],
    pub treasury_scheme: u8,
}

impl Config {
    /// Configuration de test d'un pool initialisé.
    pub fn linked() -> Self {
        let d = dex();
        Config {
            token_a_id: TOKEN_A,
            token_b_id: TOKEN_B,
            lp_token_id: LP_ID,
            swap_id: SWAP_ID,
            deposit_id: DEPOSIT_ID,
            withdraw_id: WITHDRAW_ID,
            token_a_hash: d.kcc20.hash,
            token_b_hash: d.kcc20.hash,
            modules_hash: modules_hash(),
            treasury_owner: TREASURY_OWNER,
            treasury_scheme: OWNER_P2PK_SCHNORR,
        }
    }

    /// Configuration d'un pool dont le token B est du type `kind`.
    pub fn with_b(kind: TokKind) -> Self {
        Config { token_b_hash: kind.tmpl().hash, ..Self::linked() }
    }

    /// Même configuration, modules pas encore liés (avant `init`).
    pub fn unlinked() -> Self {
        Config { swap_id: ZERO_ID, deposit_id: ZERO_ID, withdraw_id: ZERO_ID, ..Self::linked() }
    }

    /// blake3 dans l'ordre de DexAmm.configHash.
    pub fn hash(&self) -> [u8; 32] {
        let bytes = [
            self.token_a_id.as_bytes(),
            self.token_b_id.as_bytes(),
            self.lp_token_id.as_bytes(),
            self.swap_id.as_bytes(),
            self.deposit_id.as_bytes(),
            self.withdraw_id.as_bytes(),
            self.token_a_hash,
            self.token_b_hash,
            self.modules_hash,
            self.treasury_owner,
        ]
        .concat();
        // `byte[](treasury_scheme)` : un octet.
        let bytes = [bytes, vec![self.treasury_scheme]].concat();
        *blake3::hash(&bytes).as_bytes()
    }

    pub fn value(&self) -> ArtifactValue {
        obj(vec![
            ("token_a_id", V::Bytes(self.token_a_id.as_bytes().to_vec())),
            ("token_b_id", V::Bytes(self.token_b_id.as_bytes().to_vec())),
            ("lp_token_id", V::Bytes(self.lp_token_id.as_bytes().to_vec())),
            ("swap_id", V::Bytes(self.swap_id.as_bytes().to_vec())),
            ("deposit_id", V::Bytes(self.deposit_id.as_bytes().to_vec())),
            ("withdraw_id", V::Bytes(self.withdraw_id.as_bytes().to_vec())),
            ("token_a_hash", V::Bytes(self.token_a_hash.to_vec())),
            ("token_b_hash", V::Bytes(self.token_b_hash.to_vec())),
            ("modules_hash", V::Bytes(self.modules_hash.to_vec())),
            ("treasury_owner", V::Bytes(self.treasury_owner.to_vec())),
            ("treasury_scheme", V::Byte(self.treasury_scheme)),
        ])
    }
}

// ══════════════════════════════════════════════════════════════
// Divers
// ══════════════════════════════════════════════════════════════

/// scriptPubKey P2PK (consensus) d'une clé x-only.
pub fn p2pk_spk(pk: &[u8]) -> ScriptPublicKey {
    let mut script = vec![0x20];
    script.extend_from_slice(pk);
    script.push(0xac);
    ScriptPublicKey::new(0, script.into())
}

/// Frais de trésorerie : ceil(x · TREASURY_BPS / 10000), comme DexSwap.feeOn.
pub fn treasury_fee(x: i64) -> i64 {
    ((x as i128 * TREASURY_BPS as i128 + 9_999) / 10_000) as i64
}

/// État de l'AMM : engagement de config + comptabilité.
#[derive(Clone, Copy, Debug)]
pub struct Pool {
    pub cfg: Config,
    pub reserve_a: i64,
    pub reserve_b: i64,
    pub lp_vault: i64,
    pub lp_supply: i64,
}

impl Pool {
    pub fn fresh() -> Self {
        Pool { cfg: Config::linked(), reserve_a: 0, reserve_b: 0, lp_vault: LP_TOTAL, lp_supply: 0 }
    }

    /// Comptabilité mise à jour, configuration inchangée.
    pub fn with(&self, reserve_a: i64, reserve_b: i64, lp_vault: i64, lp_supply: i64) -> Self {
        Pool { reserve_a, reserve_b, lp_vault, lp_supply, ..*self }
    }

    pub fn amm_state(&self) -> Vec<(&'static str, ArtifactValue)> {
        vec![
            ("config_hash", V::Bytes(self.cfg.hash().to_vec())),
            ("reserve_a", V::Int(self.reserve_a)),
            ("reserve_b", V::Int(self.reserve_b)),
            ("lp_vault", V::Int(self.lp_vault)),
            ("lp_supply", V::Int(self.lp_supply)),
        ]
    }

    pub fn amm_bytecode(&self) -> Vec<u8> {
        dex().amm.instance(self.amm_state())
    }

    pub fn amm_value(&self) -> ArtifactValue {
        obj(self.amm_state())
    }
}

/// La version de DexAmm compilée vérifie-t-elle le template du module
/// présent (correctif IR1 : paramètre `module_in` de `delegate`) ?
pub fn amm_checks_module_template() -> bool {
    static B: OnceLock<bool> = OnceLock::new();
    *B.get_or_init(|| dex_file("contrats/DexAmm.sil").contains("int module_in"))
}

/// Sigscript de DexAmm.delegate (s'adapte aux deux versions de DexAmm).
/// `module_in` / `module` : index et template du module présent.
pub fn delegate_sigscript(amm_bc: &[u8], next: &Pool, cfg: &Config, module_in: usize, module: &Tmpl) -> Vec<u8> {
    let d = dex();
    let mut args = vec![V::Array(vec![next.amm_value()]), cfg.value()];
    if amm_checks_module_template() {
        args.extend(vec![
            V::Int(module_in as i64),
            V::Bytes(d.swap.hash.to_vec()),
            V::Bytes(d.deposit.hash.to_vec()),
            V::Bytes(d.withdraw.hash.to_vec()),
            V::Int(module.pre.len() as i64),
            V::Int(module.suf.len() as i64),
        ]);
    }
    d.amm.decl_sigscript("delegate", args, amm_bc)
}

/// Longueurs de préfixe / suffixe des templates de A et B (arguments).
pub fn token_lens(cfg: &Config) -> Vec<ArtifactValue> {
    let (a, b) = (TokKind::of_hash(&cfg.token_a_hash).tmpl(), TokKind::of_hash(&cfg.token_b_hash).tmpl());
    vec![V::Int(a.pre.len() as i64), V::Int(a.suf.len() as i64), V::Int(b.pre.len() as i64), V::Int(b.suf.len() as i64)]
}

pub fn module_state() -> ArtifactValue {
    module_state_for(AMM_ID)
}

pub fn module_state_for(amm: Hash) -> ArtifactValue {
    obj(vec![("amm_id", V::Bytes(amm.as_bytes().to_vec()))])
}

/// Bytecode d'un module (DexDeposit / DexWithdraw) lié à `amm`.
pub fn module_bytecode(t: &Tmpl, amm: Hash) -> Vec<u8> {
    t.instance(vec![("amm_id", V::Bytes(amm.as_bytes().to_vec()))])
}

/// blake3(swap_hash ‖ deposit_hash ‖ withdraw_hash), comme DexAmm.init.
pub fn modules_hash() -> [u8; 32] {
    let d = dex();
    *blake3::hash(&[d.swap.hash, d.deposit.hash, d.withdraw.hash].concat()).as_bytes()
}

/// État KCC20 (DEX/kcc20.sil).
#[derive(Clone, Debug)]
pub struct Kcc20 {
    pub amount: i64,
    pub owner: [u8; 32],
    pub owner_scheme: u8,
    pub borrow_scheme: u8,
    pub kind: TokKind,
}

/// Type de token (template KCC20).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokKind {
    /// 2 délégués / 3 sorties (DEX/kcc20.sil).
    Std,
    /// 9 délégués / 10 sorties (token KaspaRocket).
    Kr,
    /// 20 délégués / 20 sorties (variante de test).
    Big,
    /// Token MALVEILLANT : DEX/kcc20.sil sans la règle de conservation
    /// (n'importe quel leader peut créer des tokens). Même structure d'état.
    Evil,
}

impl TokKind {
    pub fn tmpl(&self) -> &'static Tmpl {
        let d = dex();
        match self {
            TokKind::Std => &d.kcc20,
            TokKind::Kr => &d.kcc20_kr,
            TokKind::Big => &d.kcc20_big,
            TokKind::Evil => &d.kcc20_evil,
        }
    }
    /// Type correspondant à un template hash.
    pub fn of_hash(h: &[u8; 32]) -> TokKind {
        [TokKind::Std, TokKind::Kr, TokKind::Big, TokKind::Evil].into_iter().find(|k| &k.tmpl().hash == h).unwrap_or(TokKind::Std)
    }
}

impl Kcc20 {
    pub fn p2pk(owner: &[u8], amount: i64) -> Self {
        Kcc20 { amount, owner: owner.try_into().unwrap(), owner_scheme: OWNER_P2PK_SCHNORR, borrow_scheme: BORROW_DISABLED, kind: TokKind::Std }
    }
    /// Vault du pool : owner = AMM, borrow désactivé.
    pub fn vault(amount: i64) -> Self {
        Kcc20 { amount, owner: AMM_ID.as_bytes(), owner_scheme: OWNER_COVENANT_ID, borrow_scheme: BORROW_DISABLED, kind: TokKind::Std }
    }
    /// UTXO possédé par un covenant quelconque (vault d'un autre pool, banque…).
    pub fn owned_by(cov: Hash, amount: i64) -> Self {
        Kcc20 { owner: cov.as_bytes(), ..Self::vault(amount) }
    }
    /// Même UTXO avec un autre type de token.
    pub fn of(mut self, kind: TokKind) -> Self {
        self.kind = kind;
        self
    }
    pub fn with_borrow(mut self, scheme: u8) -> Self {
        self.borrow_scheme = scheme;
        self
    }
    fn fields(&self, with_template: bool) -> Vec<(&'static str, ArtifactValue)> {
        let mut f = vec![];
        if with_template {
            f.push(("gen__kcc20_template", V::Bytes(self.kind.tmpl().hash.to_vec())));
        }
        f.extend(vec![
            ("amount", V::Int(self.amount)),
            ("owner", V::Bytes(self.owner.to_vec())),
            ("owner_scheme", V::Byte(self.owner_scheme)),
            ("borrow_scheme", V::Byte(self.borrow_scheme)),
            ("borrow_guard", V::Bytes(vec![0; 32])),
            ("extension_commitment", V::Bytes(EXT.to_vec())),
        ]);
        f
    }
    pub fn bytecode(&self) -> Vec<u8> {
        self.kind.tmpl().instance(self.fields(true))
    }
    /// Valeur pour `next_states` du leader (sans le champ généré).
    pub fn next_state(&self) -> ArtifactValue {
        obj(self.fields(false))
    }
}

pub fn obj(fields: Vec<(&str, ArtifactValue)>) -> ArtifactValue {
    ArtifactValue::Object(fields.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

// ══════════════════════════════════════════════════════════════
// Clés
// ══════════════════════════════════════════════════════════════

pub struct Wallet {
    pub kp: Keypair,
    pub pk: Vec<u8>,
}

pub fn wallet() -> Wallet {
    let secp = Secp256k1::new();
    let mut sk = [0u8; 32];
    loop {
        thread_rng().fill_bytes(&mut sk);
        if let Ok(s) = SecretKey::from_slice(&sk) {
            let kp = Keypair::from_secret_key(&secp, &s);
            let pk = kp.x_only_public_key().0.serialize().to_vec();
            return Wallet { kp, pk };
        }
    }
}

pub fn sign(tx: &Transaction, entries: &[UtxoEntry], idx: usize, kp: &Keypair) -> Vec<u8> {
    sign_with(tx, entries, idx, kp, SIG_HASH_ALL)
}

/// Signature Schnorr avec un type de sighash donné (dernier octet).
pub fn sign_with(tx: &Transaction, entries: &[UtxoEntry], idx: usize, kp: &Keypair, ht: SigHashType) -> Vec<u8> {
    let mtx = MutableTransaction::with_entries(tx.clone(), entries.to_vec());
    let reused = SigHashReusedValuesUnsync::new();
    let h = calc_schnorr_signature_hash(&mtx.as_verifiable(), idx, ht, &reused);
    let msg = secp256k1::Message::from_digest_slice(h.as_bytes().as_slice()).unwrap();
    let mut s = kp.sign_schnorr(msg).as_ref().to_vec();
    s.push(ht.to_u8());
    s
}

// ══════════════════════════════════════════════════════════════
// Transactions
// ══════════════════════════════════════════════════════════════

pub enum In {
    /// Covenant du DEX : bytecode de l'instance + sigscript déjà encodé.
    Cov { bytecode: Vec<u8>, cov: Hash, value: u64, sigscript: Vec<u8> },
    /// UTXO KCC20 possédé par covenant (vault) : witness PATH_NORMAL seul.
    Vault { state: Kcc20, token: Hash },
    /// UTXO KCC20 dépensé par « borrowed receive » (leader du token,
    /// witness PATH_BORROW, sans signature du propriétaire).
    Borrowed { state: Kcc20, token: Hash },
    /// UTXO KCC20 signé par son propriétaire.
    Signed { state: Kcc20, token: Hash, kp: Keypair },
    /// Portefeuille KAS (OpTrue).
    Wallet { value: u64 },
    /// Covenant dont le sigscript dépend de la transaction (signature).
    CovSigned { bytecode: Vec<u8>, cov: Hash, value: u64, sigscript: Box<dyn Fn(&Transaction, &[UtxoEntry], usize) -> Vec<u8>> },
}

pub enum Out {
    /// Continuation OU genèse de covenant (genèse si l'input `auth` ne porte
    /// pas `cov` : l'id doit alors être celui calculé par `genesis_id`).
    Cov { bytecode: Vec<u8>, cov: Hash, auth: u16, value: u64 },
    Token { state: Kcc20, token: Hash },
    /// Output token avec une valeur KAS (dust) donnée.
    TokenValued { state: Kcc20, token: Hash, value: u64 },
    Plain { value: u64 },
    /// Paiement vers un scriptPubKey donné (trésorerie…).
    Pay { spk: ScriptPublicKey, value: u64 },
}

/// Outpoint attribué par `build` à l'input `i`.
pub fn outpoint(i: usize) -> TransactionOutpoint {
    TransactionOutpoint { transaction_id: TransactionId::from_bytes([i as u8 + 1; 32]), index: 0 }
}

/// Covenant id d'une genèse d'un seul output (`out_idx`, `value`, `bytecode`)
/// autorisée par l'input `auth_input` (règle KIP-20, vérifiée par la VM).
pub fn genesis_id(auth_input: usize, out_idx: u32, value: u64, bytecode: &[u8]) -> Hash {
    let out = TransactionOutput { value, script_public_key: p2sh(bytecode), covenant: None };
    kaspa_consensus_core::hashing::covenant_id::covenant_id(outpoint(auth_input), std::iter::once((out_idx, &out)))
}

fn opaque() -> ScriptPublicKey {
    ScriptPublicKey::new(0, vec![0x51].into())
}

pub struct Built {
    pub tx: Transaction,
    pub entries: Vec<UtxoEntry>,
}

impl Built {
    pub fn run(&self, idx: usize) -> Result<(), TxScriptError> {
        let reused = SigHashReusedValuesUnsync::new();
        let cache = Cache::new(10_000);
        let populated = PopulatedTransaction::new(&self.tx, self.entries.clone());
        let cov_ctx = CovenantsContext::from_tx(&populated).map_err(TxScriptError::from)?;
        let input = self.tx.inputs[idx].clone();
        let utxo = populated.utxo(idx).unwrap();
        let mut vm = TxScriptEngine::from_transaction_input(
            &populated,
            &input,
            idx,
            utxo,
            EngineCtx::new(&cache).with_reused(&reused).with_covenants_ctx(&cov_ctx),
            EngineFlags { covenants_enabled: true, sigop_script_units: 0.into() },
        );
        vm.execute()
    }

    pub fn verify_all(&self) -> Result<(), (usize, TxScriptError)> {
        (0..self.tx.inputs.len()).try_for_each(|i| self.run(i).map_err(|e| (i, e)))
    }

    pub fn verify_all_except(&self, skip: usize) -> Result<(), (usize, TxScriptError)> {
        (0..self.tx.inputs.len()).filter(|i| *i != skip).try_for_each(|i| self.run(i).map_err(|e| (i, e)))
    }
}

fn token_of(i: &In) -> Option<Hash> {
    match i {
        In::Vault { token, .. } | In::Signed { token, .. } | In::Borrowed { token, .. } => Some(*token),
        _ => None,
    }
}

/// Construit la transaction. Pour CHAQUE token : leader = premier input de ce
/// token, ses `next_states` = outputs de ce token dans l'ordre, autorisés par
/// lui ; les autres inputs de ce token sont des délégués.
pub fn build(inputs: Vec<In>, outputs: Vec<Out>) -> Built {
    let leader = |t: Hash| inputs.iter().position(|i| token_of(i) == Some(t));

    let entries: Vec<UtxoEntry> = inputs
        .iter()
        .map(|i| match i {
            In::Cov { bytecode, cov, value, .. } | In::CovSigned { bytecode, cov, value, .. } => {
                UtxoEntry::new(*value, p2sh(bytecode), 0, false, Some(*cov))
            }
            In::Vault { state, token } | In::Signed { state, token, .. } | In::Borrowed { state, token } => {
                UtxoEntry::new(DUST, p2sh(&state.bytecode()), 0, false, Some(*token))
            }
            In::Wallet { value } => UtxoEntry::new(*value, opaque(), 0, false, None),
        })
        .collect();

    let mut next_states: BTreeMap<Hash, Vec<ArtifactValue>> = BTreeMap::new();
    let tx_outputs: Vec<TransactionOutput> = outputs
        .iter()
        .map(|o| match o {
            Out::Cov { bytecode, cov, auth, value } => TransactionOutput {
                value: *value,
                script_public_key: p2sh(bytecode),
                covenant: Some(CovenantBinding { authorizing_input: *auth, covenant_id: *cov }),
            },
            Out::Token { state, token } | Out::TokenValued { state, token, .. } => {
                let l = leader(*token).expect("output token sans input de ce token");
                next_states.entry(*token).or_default().push(state.next_state());
                let value = if let Out::TokenValued { value, .. } = o { *value } else { DUST };
                TransactionOutput {
                    value,
                    script_public_key: p2sh(&state.bytecode()),
                    covenant: Some(CovenantBinding { authorizing_input: l as u16, covenant_id: *token }),
                }
            }
            Out::Plain { value } => TransactionOutput { value: *value, script_public_key: opaque(), covenant: None },
            Out::Pay { spk, value } => TransactionOutput { value: *value, script_public_key: spk.clone(), covenant: None },
        })
        .collect();

    let tx_inputs = (0..inputs.len()).map(|i| TransactionInput::new(outpoint(i), vec![], 0, 0)).collect();
    let mut tx = Transaction::new(1, tx_inputs, tx_outputs, 0, Default::default(), 0, vec![]);
    let unsigned = tx.clone();

    for (idx, i) in inputs.iter().enumerate() {
        tx.inputs[idx].signature_script = match i {
            In::Cov { sigscript, .. } => sigscript.clone(),
            In::CovSigned { sigscript, .. } => sigscript(&unsigned, &entries, idx),
            In::Wallet { .. } => vec![],
            In::Vault { state, token } | In::Signed { state, token, .. } | In::Borrowed { state, token } => {
                let sig = match i {
                    In::Signed { kp, .. } => sign(&unsigned, &entries, idx, kp),
                    _ => vec![],
                };
                let bc = state.bytecode();
                if leader(*token) == Some(idx) {
                    let mut w = vec![if matches!(i, In::Borrowed { .. }) { PATH_BORROW } else { PATH_NORMAL }];
                    w.extend(&sig);
                    let ns = next_states.get(token).cloned().unwrap_or_default();
                    state.kind.tmpl().entry_sigscript("transfer", vec![ArtifactValue::Array(ns), V::Bytes(w)], &bc)
                } else {
                    state.kind.tmpl().entry_sigscript("transfer_delegator", vec![V::Bytes(sig)], &bc)
                }
            }
        };
    }
    Built { tx, entries }
}

// ══════════════════════════════════════════════════════════════
// Assertions
// ══════════════════════════════════════════════════════════════

pub fn assert_ok(b: &Built, what: &str) {
    if let Err((i, e)) = b.verify_all() {
        panic!("{what} : l'input {i} a échoué : {e:?}");
    }
}

/// Refusée par CHACUN des inputs `idxs`, acceptée par tous les autres.
pub fn assert_rejected_by(b: &Built, idxs: &[usize], what: &str) {
    for &i in idxs {
        if b.run(i).is_ok() {
            panic!("{what} : l'input {i} aurait dû refuser la transaction");
        }
    }
    for i in (0..b.tx.inputs.len()).filter(|i| !idxs.contains(i)) {
        if let Err(e) = b.run(i) {
            panic!("{what} : l'input {i} ne devait pas échouer : {e:?}");
        }
    }
}

/// Refusée PAR l'input `idx`, alors que tous les autres inputs (tokens
/// compris) l'acceptent : le rejet vient bien du contrat testé.
pub fn assert_rejected_only_by(b: &Built, idx: usize, what: &str) {
    if b.run(idx).is_ok() {
        panic!("{what} : l'input {idx} aurait dû refuser la transaction");
    }
    if let Err((i, e)) = b.verify_all_except(idx) {
        panic!("{what} : le rejet doit venir de l'input {idx} seul, mais l'input {i} échoue aussi : {e:?}");
    }
}

// ══════════════════════════════════════════════════════════════
// Maths de référence (i128, hors VM)
// ══════════════════════════════════════════════════════════════
// Maths de référence (i128, hors VM)
// ══════════════════════════════════════════════════════════════

pub fn isqrt(n: i128) -> i128 {
    if n < 2 {
        return n;
    }
    let mut x = (n as f64).sqrt() as i128;
    while x * x > n {
        x -= 1;
    }
    while (x + 1) * (x + 1) <= n {
        x += 1;
    }
    x
}

// ══════════════════════════════════════════════════════════════
// Pool de référence : état juste après un premier dépôt de
// 10¹⁰ A + 10⁹ B.
// ══════════════════════════════════════════════════════════════

pub const SEED_A: i64 = 10_000_000_000;
pub const SEED_B: i64 = 1_000_000_000;

pub fn first_mint(da: i64, db: i64) -> i64 {
    isqrt(da as i128 * db as i128) as i64 - MIN_LIQUIDITY
}

pub fn seeded_pool() -> Pool {
    let dl = first_mint(SEED_A, SEED_B);
    Pool::fresh().with(SEED_A, SEED_B, LP_TOTAL - dl, dl + MIN_LIQUIDITY)
}

/// ceil(x · FEE_BPS / 10000), comme DexAmm.feeOn.
pub fn fee_on(x: i128) -> i128 {
    (x * FEE_BPS as i128 + 9_999) / 10_000
}

pub fn ceil_div(a: i128, b: i128) -> i128 {
    (a + b - 1) / b
}

// ══════════════════════════════════════════════════════════════
// Transactions de liquidité (dépôt / retrait)
// ══════════════════════════════════════════════════════════════

/// Index des inputs dans les transactions de liquidité.
pub const IN_AMM: usize = 0;
pub const IN_MODULE: usize = 1;

/// Variantes d'une transaction de liquidité (tests de liens).
#[derive(Clone, Copy)]
pub struct LiqOpts {
    /// Le module (DexDeposit / DexWithdraw) est présent.
    pub with_module: bool,
    /// Covenant id de l'input module.
    pub module_cov: Option<Hash>,
    /// AMM inscrit dans l'état du module.
    pub module_amm: Hash,
    /// Configuration passée en argument (par défaut : celle du pool).
    pub cfg_arg: Option<Config>,
    /// Décalage ajouté au `lp_supply′` déclaré (0 = honnête).
    pub supply_delta: i64,
    /// Les UTXOs de l'utilisateur sont signés par une AUTRE clé.
    pub foreign_signer: bool,
}

impl Default for LiqOpts {
    fn default() -> Self {
        LiqOpts { with_module: true, module_cov: None, module_amm: AMM_ID, cfg_arg: None, supply_delta: 0, foreign_signer: false }
    }
}

fn liquidity_inputs(pool: Pool, next: Pool, module: &Tmpl, func: &str, default_cov: Hash, o: LiqOpts) -> Vec<In> {
    let cfg = o.cfg_arg.unwrap_or(pool.cfg);
    let amm_bc = pool.amm_bytecode();
    let mut inputs = vec![In::Cov {
        bytecode: amm_bc.clone(),
        cov: AMM_ID,
        value: DUST,
        sigscript: delegate_sigscript(&amm_bc, &next, &cfg, IN_MODULE, module),
    }];
    if o.with_module {
        let bc = module_bytecode(module, o.module_amm);
        let mut args = vec![
            V::Array(vec![module_state_for(o.module_amm)]),
            cfg.value(),
            V::Int(next.reserve_a),
            V::Int(next.reserve_b),
            V::Int(next.lp_vault),
            V::Int(next.lp_supply),
        ];
        args.extend(token_lens(&cfg));
        inputs.push(In::Cov {
            bytecode: bc.clone(),
            cov: o.module_cov.unwrap_or(default_cov),
            value: DUST,
            sigscript: module.decl_sigscript(func, args, &bc),
        });
    }
    inputs
}

fn liquidity_outputs(next: Pool, module: &Tmpl, default_cov: Hash, o: LiqOpts) -> Vec<Out> {
    let mut outputs = vec![Out::Cov { bytecode: next.amm_bytecode(), cov: AMM_ID, auth: 0, value: DUST }];
    if o.with_module {
        outputs.push(Out::Cov {
            bytecode: module_bytecode(module, o.module_amm),
            cov: o.module_cov.unwrap_or(default_cov),
            auth: 1,
            value: DUST,
        });
    }
    outputs
}

/// Dépôt : `da` A + `db` B apportés, `dl` LP sortis du vault LP.
pub fn deposit_tx(pool: Pool, da: i64, db: i64, dl: i64, next_lp_supply: i64, o: LiqOpts) -> Built {
    let d = dex();
    let user = wallet();
    let next = pool.with(pool.reserve_a + da, pool.reserve_b + db, pool.lp_vault - dl, next_lp_supply + o.supply_delta);
    let kb = TokKind::of_hash(&pool.cfg.token_b_hash);

    let mut inputs = liquidity_inputs(pool, next, &d.deposit, "deposit", DEPOSIT_ID, o);
    inputs.extend(vec![
        In::Vault { state: Kcc20::vault(pool.reserve_a), token: TOKEN_A },
        In::Signed { state: Kcc20::p2pk(&user.pk, da), token: TOKEN_A, kp: user.kp },
        In::Vault { state: Kcc20::vault(pool.reserve_b).of(kb), token: TOKEN_B },
        In::Signed { state: Kcc20::p2pk(&user.pk, db).of(kb), token: TOKEN_B, kp: user.kp },
        In::Vault { state: Kcc20::vault(pool.lp_vault), token: LP_ID },
        In::Wallet { value: 1_000_000 },
    ]);
    let mut outputs = liquidity_outputs(next, &d.deposit, DEPOSIT_ID, o);
    outputs.extend(vec![
        Out::Token { state: Kcc20::vault(next.reserve_a), token: TOKEN_A },
        Out::Token { state: Kcc20::vault(next.reserve_b).of(kb), token: TOKEN_B },
        Out::Token { state: Kcc20::vault(next.lp_vault), token: LP_ID },
        Out::Token { state: Kcc20::p2pk(&user.pk, dl), token: LP_ID },
    ]);
    build(inputs, outputs)
}

/// Retrait : `dl` LP rendus au vault LP, `da` A + `db` B rendus.
pub fn withdraw_tx(pool: Pool, dl: i64, da: i64, db: i64, o: LiqOpts) -> Built {
    let d = dex();
    let user = wallet();
    let signer = if o.foreign_signer { wallet().kp } else { user.kp };
    let next = pool.with(pool.reserve_a - da, pool.reserve_b - db, pool.lp_vault + dl, pool.lp_supply - dl + o.supply_delta);
    let kb = TokKind::of_hash(&pool.cfg.token_b_hash);

    let mut inputs = liquidity_inputs(pool, next, &d.withdraw, "withdraw", WITHDRAW_ID, o);
    inputs.extend(vec![
        In::Vault { state: Kcc20::vault(pool.reserve_a), token: TOKEN_A },
        In::Vault { state: Kcc20::vault(pool.reserve_b).of(kb), token: TOKEN_B },
        In::Vault { state: Kcc20::vault(pool.lp_vault), token: LP_ID },
        In::Signed { state: Kcc20::p2pk(&user.pk, dl), token: LP_ID, kp: signer },
        In::Wallet { value: 1_000_000 },
    ]);
    let mut outputs = liquidity_outputs(next, &d.withdraw, WITHDRAW_ID, o);
    outputs.push(Out::Token { state: Kcc20::vault(next.reserve_a), token: TOKEN_A });
    if da > 0 {
        outputs.push(Out::Token { state: Kcc20::p2pk(&user.pk, da), token: TOKEN_A });
    }
    outputs.push(Out::Token { state: Kcc20::vault(next.reserve_b).of(kb), token: TOKEN_B });
    if db > 0 {
        outputs.push(Out::Token { state: Kcc20::p2pk(&user.pk, db).of(kb), token: TOKEN_B });
    }
    outputs.push(Out::Token { state: Kcc20::vault(next.lp_vault), token: LP_ID });
    build(inputs, outputs)
}

/// LP max d'un dépôt suivant : min(da·L/A, db·L/B).
pub fn max_mint(p: Pool, da: i64, db: i64) -> i64 {
    let l = p.lp_supply as i128;
    (da as i128 * l / p.reserve_a as i128).min(db as i128 * l / p.reserve_b as i128) as i64
}

/// Parts max rendues pour `dl` LP : (dl·A/L, dl·B/L).
pub fn max_redeem(p: Pool, dl: i64) -> (i64, i64) {
    let l = p.lp_supply as i128;
    ((dl as i128 * p.reserve_a as i128 / l) as i64, (dl as i128 * p.reserve_b as i128 / l) as i64)
}

// ══════════════════════════════════════════════════════════════
// Transactions de swap (DexAmm.delegate + DexSwap.swap)
// ══════════════════════════════════════════════════════════════

/// Mode de paiement de la trésorerie.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Treasury {
    /// (a) nouvel UTXO de la trésorerie.
    New,
    /// (b) borrow d'un UTXO existant de la trésorerie (montant initial donné).
    Borrow(i64),
}

/// Variantes d'un swap (honnête par défaut).
#[derive(Clone)]
pub struct SwapOpts {
    pub treasury: Treasury,
    /// Montant versé à la trésorerie (par défaut : exactement les frais).
    pub treasury_paid: Option<i64>,
    /// Owner réel de la sortie (ou de l'UTXO emprunté) de trésorerie.
    pub treasury_owner: Option<[u8; 32]>,
    /// La trésorerie est payée dans le token SORTANT au lieu du token entrant.
    pub treasury_wrong_token: bool,
    /// Configuration passée en argument (par défaut : celle du pool).
    pub cfg_arg: Option<Config>,
    /// DexSwap est présent.
    pub with_module: bool,
    /// Nombre d'UTXOs du trader pour le token apporté.
    pub n_utxos: usize,
    /// Type réel des UTXOs B (par défaut : celui de la config).
    pub real_b: Option<TokKind>,
    // Attaques sur les vaults.
    pub steal_lp_vault: bool,
    pub second_vault_a: Option<i64>,
    pub vault_a_borrow: Option<u8>,
    pub fake_vault_a_amount: Option<i64>,
    /// Falsifie un argument entier de DexSwap.swap : (index dans la liste
    /// d'arguments, delta). Index : 2 next_reserve_a, 3 next_reserve_b,
    /// 4 vault_a_out, 5 vault_b_out, 6 treasury_out, 7 treasury_in,
    /// 8 treasury_paid, 9..12 longueurs de templates.
    pub tamper: Option<(usize, i64)>,
    /// Valeur KAS de la continuation de l'AMM (dust).
    pub amm_out_value: Option<u64>,
    /// Valeur KAS de la continuation de DexSwap (dust).
    pub module_out_value: Option<u64>,
    /// Valeur KAS de la continuation du vault A (dust).
    pub vault_a_out_value: Option<u64>,
    /// Les UTXOs du trader sont signés par une AUTRE clé que leur propriétaire.
    pub foreign_signer: bool,
    /// UTXO supplémentaire (token, état) que l'attaquant tente d'emporter :
    /// ajouté en input (autorisation « covenant », witness 0x00) et envoyé
    /// à l'attaquant.
    pub steal: Option<(Hash, Kcc20)>,
    /// Montant RÉEL de l'UTXO apporté par le trader pour le token entrant
    /// (par défaut : Δ + frais). Sert à tester la conservation des tokens.
    pub user_in_override: Option<i64>,
}

impl Default for SwapOpts {
    fn default() -> Self {
        SwapOpts {
            treasury: Treasury::New,
            treasury_paid: None,
            treasury_owner: None,
            treasury_wrong_token: false,
            cfg_arg: None,
            with_module: true,
            n_utxos: 1,
            real_b: None,
            steal_lp_vault: false,
            second_vault_a: None,
            vault_a_borrow: None,
            fake_vault_a_amount: None,
            tamper: None,
            amm_out_value: None,
            module_out_value: None,
            vault_a_out_value: None,
            foreign_signer: false,
            steal: None,
            user_in_override: None,
        }
    }
}

/// Index du module DexSwap dans une transaction de swap.
pub const IN_SWAP: usize = 1;

/// Swap. `da` / `db` : variation des réserves A / B (signées ; exactement une
/// positive pour un swap honnête).
pub fn swap_tx(pool: Pool, da: i64, db: i64, o: SwapOpts) -> Built {
    let d = dex();
    let user = wallet();
    let signer = if o.foreign_signer { wallet().kp } else { user.kp };
    let cfg = o.cfg_arg.unwrap_or(pool.cfg);
    let ka = TokKind::of_hash(&pool.cfg.token_a_hash);
    let kb = o.real_b.unwrap_or(TokKind::of_hash(&pool.cfg.token_b_hash));
    let next = pool.with(pool.reserve_a + da, pool.reserve_b + db, pool.lp_vault, pool.lp_supply);

    // Token entrant et frais de trésorerie.
    let a_in = da > 0;
    let delta = if a_in { da } else { db.max(0) };
    let paid = o.treasury_paid.unwrap_or(treasury_fee(delta));
    let t_owner = o.treasury_owner.unwrap_or(cfg.treasury_owner);
    // Token dans lequel la trésorerie est payée.
    let pay_in_a = a_in != o.treasury_wrong_token;
    let (pay_token, pay_kind) = if pay_in_a { (TOKEN_A, ka) } else { (TOKEN_B, kb) };

    let split = |total: i64, n: usize| -> Vec<i64> {
        let n = n as i64;
        (0..n).map(|i| total / n + if i < total % n { 1 } else { 0 }).collect()
    };

    // ── Inputs de tokens (après AMM et DexSwap) ──
    let base = if o.with_module { 2 } else { 1 };
    let mut tok_in: Vec<In> = vec![];
    let mut treasury_in: i64 = -1;
    let borrowed = |amount: i64| Kcc20::p2pk(&t_owner, amount).of(pay_kind).with_borrow(BORROW_AMOUNT_THRESHOLD);

    // Token A.
    if let (Treasury::Borrow(t0), true) = (o.treasury, pay_in_a) {
        treasury_in = (base + tok_in.len()) as i64;
        tok_in.push(In::Borrowed { state: borrowed(t0), token: TOKEN_A });
    }
    let mut vault_a = Kcc20::vault(o.fake_vault_a_amount.unwrap_or(pool.reserve_a)).of(ka);
    if let Some(s) = o.vault_a_borrow {
        vault_a = vault_a.with_borrow(s);
    }
    let vault_a_amount = vault_a.amount;
    tok_in.push(In::Vault { state: vault_a, token: TOKEN_A });
    if da > 0 {
        let total = o.user_in_override.unwrap_or(da + if pay_in_a { paid } else { 0 });
        for x in split(total, o.n_utxos) {
            tok_in.push(In::Signed { state: Kcc20::p2pk(&user.pk, x).of(ka), token: TOKEN_A, kp: signer });
        }
    }
    if let Some(a) = o.second_vault_a {
        tok_in.push(In::Vault { state: Kcc20::vault(a).of(ka), token: TOKEN_A });
    }
    // Token B.
    if let (Treasury::Borrow(t0), false) = (o.treasury, pay_in_a) {
        treasury_in = (base + tok_in.len()) as i64;
        tok_in.push(In::Borrowed { state: borrowed(t0), token: TOKEN_B });
    }
    tok_in.push(In::Vault { state: Kcc20::vault(pool.reserve_b).of(kb), token: TOKEN_B });
    if db > 0 {
        let total = o.user_in_override.unwrap_or(db + if !pay_in_a { paid } else { 0 });
        for x in split(total, o.n_utxos) {
            tok_in.push(In::Signed { state: Kcc20::p2pk(&user.pk, x).of(kb), token: TOKEN_B, kp: signer });
        }
    }
    if let Some((t, st)) = &o.steal {
        tok_in.push(In::Vault { state: st.clone(), token: *t });
    }
    if o.steal_lp_vault {
        tok_in.push(In::Vault { state: Kcc20::vault(pool.lp_vault), token: LP_ID });
    }
    // Si la trésorerie est payée dans le token sortant, le trader doit
    // fournir ce montant en plus.
    if o.treasury_wrong_token && paid > 0 {
        let (t, k) = if pay_in_a { (TOKEN_A, ka) } else { (TOKEN_B, kb) };
        tok_in.push(In::Signed { state: Kcc20::p2pk(&user.pk, paid).of(k), token: t, kp: user.kp });
    }
    tok_in.push(In::Wallet { value: 1_000_000 });

    // ── Outputs ──
    let mut outputs = vec![Out::Cov { bytecode: next.amm_bytecode(), cov: AMM_ID, auth: 0, value: o.amm_out_value.unwrap_or(DUST) }];
    if o.with_module {
        outputs.push(Out::Cov {
            bytecode: module_bytecode(&d.swap, AMM_ID),
            cov: SWAP_ID,
            auth: 1,
            value: o.module_out_value.unwrap_or(DUST),
        });
    }
    let mut treasury_out: i64 = -1;
    let mut push_treasury = |outputs: &mut Vec<Out>| {
        treasury_out = outputs.len() as i64;
        let state = match o.treasury {
            Treasury::New => Kcc20::p2pk(&t_owner, paid).of(pay_kind),
            Treasury::Borrow(t0) => borrowed(t0 + paid),
        };
        outputs.push(Out::Token { state, token: pay_token });
    };
    // Token A : [trésorerie' (borrow)], vault A', [trésorerie (nouvel UTXO)], [A trader].
    if pay_in_a && matches!(o.treasury, Treasury::Borrow(_)) {
        push_treasury(&mut outputs);
    }
    let vault_a_out = outputs.len() as i64;
    outputs.push(Out::TokenValued {
        state: Kcc20::vault(next.reserve_a).of(ka),
        token: TOKEN_A,
        value: o.vault_a_out_value.unwrap_or(DUST),
    });
    if pay_in_a && o.treasury == Treasury::New {
        push_treasury(&mut outputs);
    }
    let user_a_out = (-da).max(0) + o.second_vault_a.unwrap_or(0) + (vault_a_amount - pool.reserve_a);
    if user_a_out > 0 {
        outputs.push(Out::Token { state: Kcc20::p2pk(&user.pk, user_a_out).of(ka), token: TOKEN_A });
    }
    // Token B.
    if !pay_in_a && matches!(o.treasury, Treasury::Borrow(_)) {
        push_treasury(&mut outputs);
    }
    let vault_b_out = outputs.len() as i64;
    outputs.push(Out::Token { state: Kcc20::vault(next.reserve_b).of(kb), token: TOKEN_B });
    if !pay_in_a && o.treasury == Treasury::New {
        push_treasury(&mut outputs);
    }
    if db < 0 {
        outputs.push(Out::Token { state: Kcc20::p2pk(&user.pk, -db).of(kb), token: TOKEN_B });
    }
    if o.steal_lp_vault {
        outputs.push(Out::Token { state: Kcc20::p2pk(&user.pk, pool.lp_vault), token: LP_ID });
    }
    if let Some((t, st)) = &o.steal {
        outputs.push(Out::Token { state: Kcc20::p2pk(&user.pk, st.amount).of(st.kind), token: *t });
    }

    // ── AMM et DexSwap ──
    let amm_bc = pool.amm_bytecode();
    let mut inputs = vec![In::Cov {
        bytecode: amm_bc.clone(),
        cov: AMM_ID,
        value: DUST,
        sigscript: delegate_sigscript(&amm_bc, &next, &cfg, IN_MODULE, &d.swap),
    }];
    if o.with_module {
        let bc = module_bytecode(&d.swap, AMM_ID);
        let mut args = vec![
            V::Array(vec![module_state()]),
            cfg.value(),
            V::Int(next.reserve_a),
            V::Int(next.reserve_b),
            V::Int(vault_a_out),
            V::Int(vault_b_out),
            V::Int(treasury_out),
            V::Int(treasury_in),
            V::Int(paid),
        ];
        args.extend(token_lens(&cfg));
        if let Some((i, delta)) = o.tamper {
            if let V::Int(v) = args[i] {
                args[i] = V::Int(v + delta);
            } else {
                panic!("argument {i} n'est pas un entier");
            }
        }
        inputs.push(In::Cov { bytecode: bc.clone(), cov: SWAP_ID, value: DUST, sigscript: d.swap.decl_sigscript("swap", args, &bc) });
    }
    inputs.extend(tok_in);
    build(inputs, outputs)
}

/// Quantité max de l'autre token reçue pour `x_in` apporté (réserves x, y),
/// frais LP déduits (les frais de trésorerie sont payés EN PLUS).
pub fn max_out(x: i64, y: i64, x_in: i64) -> i64 {
    let (x, y) = (x as i128, y as i128);
    let x_adj = x + x_in as i128 - fee_on(x_in as i128);
    (y - ceil_div(x * y, x_adj)) as i64
}

/// Index des inputs qui refusent la transaction.
pub fn failing_inputs(b: &Built) -> Vec<usize> {
    (0..b.tx.inputs.len()).filter(|i| b.run(*i).is_err()).collect()
}
