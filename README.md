# DEX SilverScript contracts

A constant-product AMM for **token A / token B** pairs (KCC20 / KCC20), written in [SilverScript](https://github.com/kaspanet/silverscript) for Kaspa covenants.

Uploaded by **La Gauffre**.

> ## ⚠️ AI-generated first draft — not audited, not for production
>
> **The contracts and this document were produced by an AI assistant.** They are a **first draft**.
>
> - They have **not been audited**. They have only been exercised by a VM test suite (135 functional and adversarial tests, published in `test/`).
> - They **must be reviewed several times**, by several people, before they can be considered final. Both the logic and the code need human review, especially the KCC20 interactions (including the treasury "borrowed receive"), the 128-bit arithmetic, the configuration commitment, the genesis / `init` flow and every "who may spend what" rule.
> - **Do not deploy them or use them with real funds** until that review is complete and the open issues listed in §10 are resolved.
>
> This draft has already had real bugs, found by the tests or by review: an earlier `init` used `OpCovOutputCount` on genesis outputs and could never succeed, and an earlier `delegate` accepted any UTXO carrying a module's covenant id as that module, which let anyone drain a pool (now fixed, see §11). Expect more.

## Files

| File | Role |
|---|---|
| `DexAmm.sil` | Core of a pool: state (configuration commitment + accounting), owns vault A, vault B and the LP vault. Entrypoints `init` and `delegate` |
| `DexSwap.sil` | Swap module: constant product, LP fee, treasury fee |
| `DexDeposit.sil` | Liquidity deposit module: LP issued from the LP vault |
| `DexWithdraw.sil` | Liquidity withdrawal module: LP returned to the LP vault |
| `WrappedKaspa.sil` | Wrapped Kaspa (WKAS): a 1:1 KAS-backed KCC20 token, usable in the DEX like any other token (§12) |

**Note on paths.** Paths such as `DEX/test/…`, `DEX/ARCHITECTURE.md`, `DEX/kcc20.sil` or `DEX/contrats/…` below refer to the development workspace. Only the contracts and this README are published in this repository. The token standard (`kcc20.sil`, `mint.sil`) is not included.

**KAS.** Pools are token/token only. KAS are traded through **WKAS** (`WrappedKaspa.sil`), a KCC20 token backed 1:1 by KAS: a WKAS / token pool is an ordinary pool.

---

# Execution logic

## 1. Scope

A constant-product AMM for one **token A / token B** pair per pool (both KCC20). It supports:

| Feature | Where |
|---|---|
| Swap A ⇄ B | `DexAmm.delegate` + `DexSwap.swap` |
| Add liquidity (LP tokens issued) | `DexAmm.delegate` + `DexDeposit.deposit` |
| Remove liquidity (LP tokens returned) | `DexAmm.delegate` + `DexWithdraw.withdraw` |

**Fees of a swap**, both taken on the token x that comes **in** (`Δx` = increase of its reserve):
- **LP fee: 0.5 %** (`fee_bps = 50`) of `Δx`, kept in x's reserve. It pays the liquidity providers.
- **Treasury fee: 0.3 %** (`treasury_bps = 30`) of `Δx`, paid **on top**, in token x, to a KCC20 output owned by the protocol treasury. In total the trader pays 0.8 %.
- Deposits and withdrawals pay no fee.

There is **no admin and no governance**: the treasury and the fee rates cannot be changed after a pool is created.

**Front-end conventions (not enforceable on-chain).** A contract cannot see other pools, so these are front-end / indexer rules:
- one official pool per pair;
- canonical ordering of the pair (e.g. `token_a_id < token_b_id`);
- the same treasury for every pool.

`A ≠ B`, `LP ≠ A` and `LP ≠ B` **are** checked on-chain, in `init`.

---

## 2. Facts about the token standard that the design relies on

| Fact (from `DEX/kcc20.sil` / `DEX/mint.sil`) | Consequence |
|---|---|
| `transfer` enforces `output_total == input_total` and `amount >= 0`. There is no mint and no burn in the token. | Burning LP is impossible, and minting is only possible through `PublicMint`. |
| `PublicMint.mint` and `PublicMint.split` have **no caller restriction**. | A live LP `PublicMint` would let anyone mint LP. The whole LP supply is therefore minted **once**, at `init`, into a vault (pre-minted LP). |
| A UTXO with `owner_scheme = 0x04` (covenant id) is released whenever `OpCovInputCount(owner) > 0`. | All three vaults are released whenever `DexAmm` is an input, so the module present must constrain them (or forbid them). |
| Anyone can create a KCC20 UTXO *displaying* `owner = X`. | A UTXO "owned by the AMM" proves nothing. Vaults are identified by an **exhaustive scan** plus a **balance pinned in the AMM state**. |
| **Borrowed receive**: a borrow-enabled UTXO may be spent as the token **leader**, without its owner's signature, if its amount increases (by more than a threshold) and it keeps the same owner, scheme, borrow scheme and guard. Its successor is the leader's **first** output (`next_states[0]`). | Vaults must have `borrow_scheme = BORROW_DISABLED` (checked on every use). The treasury, on the contrary, can use borrow to **receive** fees in an existing UTXO (§5.3). |
| The first token input is the `transfer` leader. Its `next_states` define **all** outputs of that token. All `extension_commitment` values must match. | Transaction builders must order inputs and outputs accordingly. Vault and treasury outputs copy the token's `extension_commitment`. |
| Token "types" differ only by `MAX_DELEGATES` / `MAX_TOKEN_OUTPUTS`. That changes the template hash and suffix length, never the state layout. | One set of DEX contracts serves every type, and A and B may be of different types. Only their template hashes (committed) and prefix / suffix lengths (arguments) vary. |
| `PublicMint` shares its token's covenant id. | A `PublicMint` input of A or B makes the vault scan fail (template mismatch), so it must never be part of a DEX transaction. |

---

## 3. Components of a pool

| # | Component | Kind | Holds | Spending paths |
|---|---|---|---|---|
| 1 | `DexAmm` | Singleton covenant | Config commitment + accounting, owns the three vaults | `init`, `delegate` |
| 2 | `DexSwap` | Singleton covenant | Swap logic | `swap` |
| 3 | `DexDeposit` | Singleton covenant | Deposit logic | `deposit` |
| 4 | `DexWithdraw` | Singleton covenant | Withdrawal logic | `withdraw` |
| 5 | Vault A | KCC20 UTXO (token A) | Reserve A. `owner = DexAmm`, `0x04`, borrow off | KCC20 `transfer` / `transfer_delegator` |
| 6 | Vault B | KCC20 UTXO (token B) | Reserve B. Same | KCC20 |
| 7 | LP vault | KCC20 UTXO (LP token) | Unissued LP. Same | KCC20 |

All covenant entrypoints are declared `#[covenant(binding = auth, from = 1, to = 1, groups = single)]`. This means:
- each continues as **exactly one** output with its own template;
- no second UTXO with the same covenant id can be continued in the same transaction;
- the compiler-generated wrapper validates that continuation's state.

**Why every operation is a module.** The swap used to be an entrypoint of `DexAmm`. With the treasury fee (two payment modes, one more template read) it exceeded the **244-item consensus stack limit**. Moving it into `DexSwap`, next to `DexDeposit` and `DexWithdraw`, gives each operation its own stack budget. `DexAmm` only keeps `init` and a generic `delegate` (3.1 KB).

Each pool has its **own** LP token (own covenant id). LP tokens of different pools are not interchangeable.

KAS are only used for network fees and the dust of each UTXO.

### 3.1 State and configuration commitment

**`DexAmm` state** (5 fields; copied verbatim as `AmmState` in the three modules):

| Field | Meaning | Mutable? |
|---|---|---|
| `config_hash` | Commitment to the frozen configuration (below) | Once, by `init` (records the module ids) |
| `reserve_a`, `reserve_b` | Exact balances of vault A and vault B | Swap, deposit, withdraw |
| `lp_vault` | Exact balance of the LP vault | Deposit, withdraw |
| `lp_supply` | LP issued: circulating + `MIN_LIQUIDITY` | Deposit, withdraw |

**Configuration** (`struct Config`, passed as an **argument** to every entrypoint and checked against `config_hash`):

```
config_hash = blake3(token_a_id ‖ token_b_id ‖ lp_token_id
                     ‖ swap_id ‖ deposit_id ‖ withdraw_id
                     ‖ token_a_hash ‖ token_b_hash ‖ modules_hash
                     ‖ treasury_owner ‖ treasury_scheme)
```

| Config field | Meaning |
|---|---|
| `token_a_id`, `token_b_id`, `lp_token_id` | Covenant ids of the three tokens |
| `swap_id`, `deposit_id`, `withdraw_id` | Covenant ids of the modules (**zero before `init`**: that is what "not initialized" means) |
| `token_a_hash`, `token_b_hash` | KCC20 template hashes of A and B |
| `modules_hash` | `blake3(swap_hash ‖ deposit_hash ‖ withdraw_hash)`, the expected module templates |
| `treasury_owner`, `treasury_scheme` | KCC20 owner of the treasury (x-only key for P2PK, key hash for P2PKH, script hash for P2SH, covenant id). **Fixed at pool creation, never changed** |

**Why a commitment instead of fields?** With the configuration stored in clear (13+ state fields, copied several times by the covenant wrapper), the consensus stack limit was exceeded. Committing it reduces the state to 5 fields. The configuration is public data, which any client can rebuild from the `init` transaction.

**Template lengths** (`prefix_len` / `suffix_len` of A and B) are neither stored nor committed. They are passed as arguments, and they need no trust: the template **hash** commits to the prefix and suffix bytes, so wrong lengths make the templated read or check fail.

**Compile-time parameters**, identical for every pool:
- `DexAmm`: LP KCC20 template (`lp_prefix_len`, `lp_suffix_len`, `lp_hash`) and LP PublicMint template (`pm_*`);
- `DexSwap`: `DexAmm` template, `fee_bps` (50 = 0.5 %), `treasury_bps` (30 = 0.3 %);
- `DexDeposit` / `DexWithdraw`: `DexAmm` template and LP KCC20 template.

**Modules** (`DexSwap`, `DexDeposit`, `DexWithdraw`): a single state field, `amm_id`, frozen from birth.

### 3.2 Why there is no circular dependency

A KIP-20 covenant id is `hash(authorizing outpoint, the group's outputs incl. scriptPubKey)`, and the scriptPubKey contains the state. Two covenants therefore cannot embed each other's ids at creation. The draft breaks the cycle as follows:

1. `DexAmm` is created first, with a configuration whose module ids are zero.
2. The modules are created **during `DexAmm.init`**, with `amm_id` already in their state. Their ids only depend on their own outputs, so they are computable.
3. `init` checks each module output (template and `amm_id`), then commits the module ids in the new `config_hash`.
4. **Template hashes** are not circular either. Module hashes live in `DexAmm`'s **state** (inside the config commitment). `DexAmm`'s hash lives in the modules' **code**. `DexAmm`'s code does not depend on them.

At every operation, the link is verified **in both directions**: the AMM requires one of its designated modules, and the module requires that the AMM's committed configuration designates it.

---

## 4. Trust model: who verifies what

```
Vault A  ──owner──▶
Vault B  ──owner──▶ DexAmm ── delegate : exactly one of
LP vault ──owner──▶   │
                      ├── DexSwap      (verifies EVERYTHING of a swap, incl. treasury fee)
                      ├── DexDeposit   (verifies EVERYTHING of a deposit)
                      └── DexWithdraw  (verifies EVERYTHING of a withdrawal)
```

**Rule:** every covenant that releases value must either verify the economics itself, or require the presence of a covenant that does.

A covenant cannot see which entrypoint another covenant selected, only that it is present. That is why each module has exactly **one** path: its presence is proof that its logic runs.

| Covenant / path | Requires present | Forbids | Verifies itself |
|---|---|---|---|
| `DexAmm.delegate` | **Exactly one** of `DexSwap` / `DexDeposit` / `DexWithdraw` | — | Config hash, frozen, initialized; own dust |
| `DexSwap.swap` | `DexAmm` whose config designates it, vaults A and B, a treasury output | `DexDeposit`, `DexWithdraw`, **any** LP input | Config hash, AMM output state, both vaults, exactly one incoming token, constant product with LP fee, treasury fee |
| `DexDeposit.deposit` | `DexAmm` whose config designates it, the three vaults | `DexWithdraw` | Config hash, AMM output state, three vaults, deposit formula |
| `DexWithdraw.withdraw` | `DexAmm` whose config designates it, the three vaults | `DexDeposit` | Config hash, AMM output state, three vaults, withdrawal formula |
| `DexAmm.init` | LP `PublicMint` input | Module ids already set | `A ≠ B ≠ LP`, module geneses, new config commitment, full LP mint into the LP vault |

---

## 5. Shared building blocks

### 5.1 Vault identification: `scanOwned` + `checkVault`

Used by the three modules.

1. `OpCovInputCount(token) <= MAX_KCC20_SCAN` (10), so the scan is never truncated.
2. Read **every** input of that covenant with the token's KCC20 template. Count those with `owner == DexAmm` and `owner_scheme == 0x04`.
3. Require **exactly one**. Zero means the vault is missing; two or more means an injected look-alike.
4. Require `amount == expected` (the balance pinned in AMM state) and `borrow_scheme == BORROW_DISABLED`.
5. **Continuation index:**
   - `DexSwap`: passed as an argument (`vault_a_out`, `vault_b_out`). With a treasury borrow, KCC20 requires the **treasury** successor to be the first output of the token, so the vault cannot be;
   - `DexDeposit` / `DexWithdraw`: derived (`OpCovOutputIdx(token, 0)`), which means the vault continuation is the **first output of its token**.
6. Build the expected continuation: same owner and scheme, borrow off, same `borrow_guard` and `extension_commitment`, new `amount`, `kcc20_template = token template hash`.
7. `validateOutputStateWithInputTemplate`: the output scriptPubKey is the KCC20 template, reused from the vault input's own sigscript, carrying that state.
8. `OpOutputCovenantId(out) == token`: the output really belongs to the token covenant.
9. The output value is at least the vault's input value (its dust cannot be skimmed).

A forged vault is only accepted if it holds **exactly** the pinned balance. The attacker's tokens then become the pool's reserve, so there is nothing to gain.

### 5.2 128-bit arithmetic: `mul128` + `requireMulLe`

Script integers are int64, and reserve × reserve overflows above ~3·10⁹ per side. Every economic check is therefore written as `a·b ≤ c·d`, computed exactly in 128 bits:

- split each operand (`0 ≤ x < 2⁶²`) into two 31-bit limbs (written inline, to keep stack usage low);
- build `hi·2⁶² + lo` (bounds are documented in the code; no intermediate exceeds 2⁶³);
- compare `(hi, lo)` lexicographically.

**There is no division in the economic checks.** The transaction *proposes* the new balances and the contract *verifies* them. Rounding cannot work against the pool, because any surplus is simply a donation.

Supported balances: `< 2⁶²` (≈ 4.6·10¹⁸ base units) per reserve, enforced by every module (a larger reserve would freeze the pool).

### 5.3 Fees

`feeOn(x, bps) = ceil(x · bps / 10000)`, computed without overflow. Both fees are rounded **up**, so a 1-unit swap still pays 1 unit to the treasury.

**LP fee (0.5 %).** Applied to the token that **enters** the pool and kept in its reserve, so `A·B` strictly grows and LPs earn it:

```
(A' − lpFee(ΔA⁺)) · (B' − lpFee(ΔB⁺)) ≥ A · B
```

**Treasury fee (0.3 %, on top).** The treasury must receive at least `ceil(Δx · 30 / 10000)` units of the incoming token x, in a KCC20 output of token x whose owner is `(cfg.treasury_owner, cfg.treasury_scheme)`. The trader chooses one of two ways (argument `treasury_in`):

| Mode | `treasury_in` | What the treasury output must be |
|---|---|---|
| **(a) New UTXO** | `-1` | A **new** KCC20 output at `treasury_out` = **`vault_x_out + 1`** (right after this pool's vault continuation of x): owner = treasury, borrow disabled, `borrow_guard = 0`, `amount = treasury_paid`. Its template and `extension_commitment` are taken from the token's leader input |
| **(b) Borrow** | index of an existing treasury UTXO | That input must belong to the treasury (owner and scheme). Its successor at `treasury_out` = **`vault_x_out − 1`** (right before the vault: KCC20 makes the borrowed successor the token's first output) keeps **the same state** (owner, scheme, borrow scheme, guard, extension commitment) with `amount + treasury_paid`. KCC20 lets anyone do this without the treasury's signature ("borrowed receive"), as long as the UTXO has borrow enabled and is the token **leader** |

In both modes `treasury_paid ≥ fee` and `OpOutputCovenantId(treasury_out) == token x`.

**Why the treasury output is bound to the vault output.** Each pool's vault continuation is a distinct output, so binding the treasury output to it gives every pool its **own** treasury output. Without this rule, two pools receiving the same token in one transaction could reference a single treasury output and pay `max(fee₁, fee₂)` instead of `fee₁ + fee₂` (audit finding F1, fixed).

**Trade-offs of the two modes:**

| | (a) New UTXO | (b) Borrow |
|---|---|---|
| Contention | None | **Strong**: the borrowed treasury UTXO changes at every swap that uses it, for **all pools** of that token. The front end needs several treasury UTXOs per token and should pick a free one |
| Cost | Each swap creates a UTXO, with its KAS dust (storage mass), paid by the trader | No new UTXO |
| Treasury management | Many small UTXOs to consolidate | Few UTXOs |
| Limits (2/3 token type) | — | Treasury, vault and one trader UTXO use the 3 inputs of the token |
| Supported borrow schemes | — | Those that keep `borrow_guard` unchanged: **amount-threshold** and **Schnorr signature**. Not the hash chain |

**A swap where no reserve increases is refused** (`exactly one incoming token`). It would move the pool UTXO for nothing and invalidate pending swaps (griefing). Every accepted swap brings tokens in and pays at least 1 unit to the treasury.

---

## 6. Execution flows

Notation: `A` = `reserve_a`, `B` = `reserve_b`, `L` = `lp_supply`, `V` = `lp_vault`. A prime (′) means "after". `cfg` is the configuration argument. Every operation spends `DexAmm` through `delegate(newStates, cfg, module_in, swap_hash, deposit_hash, withdraw_hash, module_prefix_len, module_suffix_len)`, written `delegate` below. Every module also requires both new reserves to stay below 2⁶².

### 6.1 Pool genesis (2 transactions)

**Tx 1 — create `DexAmm`.** The front end creates the UTXO with `config_hash` = commitment of the configuration with **zero** module ids, the treasury owner and scheme, `lp_vault = lp_total`, and zero reserves and supply.

Separately, the LP token must exist with a `PublicMint` holding `remaining = mint_amount = lp_total`.

**Tx 2 — `DexAmm.init`.**

| Inputs | Outputs |
|---|---|
| 0 `DexAmm`, `init` | 0 `DexAmm′` (config_hash with module ids) |
| 1 LP `PublicMint`, `mint` | 1 `DexSwap` genesis (authorized by input 2) |
| 2, 3, 4 funding inputs | 2 `DexDeposit` genesis (authorized by input 3) |
| | 3 `DexWithdraw` genesis (authorized by input 4) |
| | 4 `PublicMint′` (`remaining = 0`), authorized by input 1 |
| | 5 LP vault (`lp_total`, owner = AMM), authorized by input 1 |

`DexAmm.init` checks, in order:
1. `configHash(cfg) == config_hash`, the three module ids are zero (not initialized), own dust kept.
2. `token_a_id ≠ token_b_id`, `lp_token_id ≠ token_a_id`, `lp_token_id ≠ token_b_id`, and **`lp_total ≥ 2⁶² − 1`**. The share value `√(A·B)/L` never decreases and reserves stay below 2⁶², so `L ≤ √(A·B) < 2⁶²`: with this minimum, the pre-minted LP can never run out (audit finding F4, fixed). The treasury scheme is a valid KCC20 owner scheme (`0x00`–`0x04`) and the treasury owner is not this AMM.
3. Accounting: `A′ = B′ = 0`, `V′ = V`, `L′ = 0`.
4. `blake3(swap_hash ‖ deposit_hash ‖ withdraw_hash) == cfg.modules_hash` (hashes passed as arguments).
5. Each module output: `validateOutputStateWithTemplate(out, { amm_id: this AMM }, prefix, suffix, hash)`. That is the right template **and** a pointer to this AMM.
6. The three module ids (`OpOutputCovenantId`) are pairwise distinct and non-zero, and `config_hash′` is the commitment of `cfg` with these ids.
7. LP mint:
   - `OpInputCovenantId(pm_in) == cfg.lp_token_id`;
   - the `PublicMint` state has `kcc20_template == lp_hash` and `remaining == lp_total`;
   - its continuation (auth-output 0) has `remaining = 0`, which excludes `split`, since a split keeps at least half;
   - its recipient (auth-output 1) is exactly the LP vault: `lp_total`, owner = this AMM, `0x04`, borrow off, `borrow_guard = 0`, the PublicMint's `extension_commitment`, bound to `lp_token_id`.

`PublicMint.mint` runs too and enforces its own rules. KIP-20 genesis ids are recomputed by the VM. A wrong id rejects the whole transaction.

After `init`, **vault A and vault B** (amount 0, owner = AMM, borrow off, each token's `extension_commitment`) must be created by any transfer of each token before the first deposit. A zero-balance look-alike is worthless.

### 6.2 Swap (A → B; B → A is symmetric)

**(a) Treasury paid with a new UTXO:**

| Inputs | Outputs |
|---|---|
| 0 `DexAmm`, `delegate(newStates, cfg)` | 0 `DexAmm′` |
| 1 `DexSwap`, `swap(…)` | 1 `DexSwap′` |
| vault A (A leader, witness `0x00`) | vault A′ (A + Δ) at `vault_a_out` |
| trader's A UTXOs (signed delegates), Δ + fee | treasury A (fee) at `treasury_out` |
| vault B (B leader) | [A change] |
| wallet (network fee) | vault B′ (B − y) at `vault_b_out`, trader's B (y) |

**(b) Treasury paid by borrow:** the treasury's A UTXO is the **A leader** (first A input, witness `0x01`), its successor `amount + fee` is the **first A output**, then vault A′ and the change.

**`DexSwap.swap(newStates, cfg, A′, B′, vault_a_out, vault_b_out, treasury_out, treasury_in, treasury_paid, a_pl, a_sl, b_pl, b_sl)`** checks:
1. own state unchanged, own dust kept;
2. exactly one AMM input and output. Read the AMM input state with the AMM template. Require `configHash(cfg) == config_hash` and `cfg.swap_id == my covenant id` (which also proves the pool is initialized);
3. no `DexDeposit`, no `DexWithdraw`, **no LP input at all** (the LP vault cannot be smuggled out), and `L > 0` (pool seeded);
4. validate the AMM output state: same `config_hash`, same `lp_vault` and `lp_supply`, reserves = `A′`, `B′`;
5. **exactly one** reserve increases (the incoming token x);
6. `A_adj = A′ − lpFee(A′ − A)` if A came in, otherwise `A′`. Same for `B_adj`. Both must be > 0, and `A · B ≤ A_adj · B_adj` (128-bit);
7. `checkVault` on vault A (`A → A′`, at `vault_a_out`) and vault B (`B → B′`, at `vault_b_out`);
8. treasury fee on x, mode (a) or (b) (§5.3).

**`DexAmm.delegate`** checks the config hash, that it is frozen and initialized, its own dust, that exactly one module is present, and that this module input **runs its committed template and points at this AMM** (`readInputStateWithTemplate` with the module hash matching its covenant id, checked against `modules_hash`). Counting covenant ids alone is not enough: a module's genesis group, created by `init` which anyone can submit, may contain extra outputs with any script that share the module's covenant id. The KCC20 leaders (conservation, released because the AMM is present, or borrow for the treasury) and the delegates (owner signatures) run too.

### 6.3 Deposit (LP issued from the LP vault)

| Inputs | Outputs |
|---|---|
| 0 `DexAmm`, `delegate(newStates, cfg)` | 0 `DexAmm′` |
| 1 `DexDeposit`, `deposit(newStates, cfg, A′, B′, V′, L′, a_pl, a_sl, b_pl, b_sl)` | 1 `DexDeposit′` |
| vault A (A leader) | vault A′ (A + da) |
| depositor's A (signed delegate) | vault B′ (B + db) |
| vault B (B leader) | LP vault′ (V − dl) |
| depositor's B (signed delegate) | depositor's LP (dl) |
| LP vault (LP leader) | [A / B change] |
| wallet (network fee) | |

**`DexDeposit.deposit`**:
1. own state unchanged, own dust kept;
2. exactly one AMM input and output. Read the AMM input state with the AMM template. Require `configHash(cfg) == config_hash`, `cfg.deposit_id == my covenant id` (which also proves the pool is initialized) and `count(cfg.withdraw_id) == 0`;
3. validate the AMM output state: same `config_hash`, accounting = the four values passed;
4. `checkVault` on vault A, vault B and the LP vault;
5. `da = A′ − A > 0`, `db = B′ − B > 0`, `dl = V − V′ > 0`;
6. first deposit (`L == 0`): `(dl + MIN_LIQUIDITY)² ≤ da · db` and `L′ = dl + MIN_LIQUIDITY`;
7. later deposits: `dl · A ≤ da · L`, `dl · B ≤ db · L` and `L′ = L + dl`. This is `dl ≤ min(da·L/A, db·L/B)`; any surplus is a gift to existing LPs.

`MIN_LIQUIDITY` (1000) is counted in `lp_supply` but stays in the vault, so it can never be withdrawn. This is the share-price inflation defence.

### 6.4 Withdrawal (LP returned to the LP vault)

| Inputs | Outputs |
|---|---|
| 0 `DexAmm`, `delegate` | 0 `DexAmm′` |
| 1 `DexWithdraw`, `withdraw(…)` | 1 `DexWithdraw′` |
| vault A (A leader) | vault A′ (A − da), withdrawer's A |
| vault B (B leader) | vault B′ (B − db), withdrawer's B |
| LP vault (LP leader) | LP vault′ (V + dl), [LP change] |
| withdrawer's LP (signed delegates) | |
| wallet (network fee) | |

**`DexWithdraw.withdraw`** runs steps 1–4 as in the deposit (with `withdraw_id`, and `DexDeposit` forbidden), then:
- `L > 0`, `da = A − A′ ≥ 0`, `db = B − B′ ≥ 0`, `dl = V′ − V > 0`;
- `L′ = L − dl` and `L′ ≥ MIN_LIQUIDITY`;
- `da · L ≤ dl · A` and `db · L ≤ dl · B`.

---

## 7. Transaction-builder rules

1. **Token leaders.** For each token, the first input of that token is the KCC20 leader, and its `next_states` list **every** output of that token, in output order. A vault can be the leader (witness = single byte `0x00`). A borrowed treasury UTXO **must** be the leader (witness `0x01`), and its successor the first output of the token.
2. **Vault outputs.** In a swap, pass the vault output indices (`vault_a_out`, `vault_b_out`). In a deposit or withdrawal, each vault continuation must be the **first output of its token**.
3. **Treasury (swap).** Add the treasury output in the **incoming** token: right **after** this pool's vault continuation of that token (new UTXO), or right **before** it (borrowed successor, which is also the token's first output). Pass its index as `treasury_out`, the borrowed input as `treasury_in` (or `-1`), and the amount as `treasury_paid`. In borrow mode, keep several treasury UTXOs per token and pick a free one.
4. **Token limits.** With the 2-delegate / 3-output type, each operation fits in ≤ 3 inputs and ≤ 3 outputs per token (in borrow mode, the trader can bring a single UTXO of the incoming token).
5. **Configuration argument.** Pass the pool's real `Config` (rebuildable from the `init` transaction), to both `DexAmm.delegate` and the module. Any other value fails the hash check.
6. **No `PublicMint`** of A or B in a DEX transaction (§2).
7. **Slippage.** Each transaction spends one specific `DexAmm` UTXO. If anything else touches the pool first, the transaction becomes invalid.
8. **Genesis ids** of the modules must be computed exactly as KIP-20 does (outpoint of the authorizing input, output index, value, scriptPubKey).

---

## 8. Security invariants and where they are enforced

| Invariant | Enforced by |
|---|---|
| The LP supply is fixed forever after `init` | `init`: PublicMint emptied (`remaining = 0`), whole supply in the vault |
| LP leave the vault only against a proportional deposit of A **and** B | `DexDeposit` formula + `checkVault(LP)`. `DexSwap` forbids LP inputs. `delegate` requires exactly one module |
| Reserves leave only against returned LP, or against incoming tokens in a swap | `DexWithdraw` formula + `checkVault` (A, B); `DexSwap` constant product |
| `x·y` never decreases on a swap | `DexSwap`, 128-bit check |
| Every swap pays 0.3 % of the incoming token to the treasury | `DexSwap.checkTreasury` (owner, scheme, token, amount ≥ fee, output bound to this pool's vault output) |
| The pre-minted LP supply never runs out | `init`: `lp_total ≥ 2⁶² − 1` |
| A treasury borrow cannot take anything from the treasury | `DexSwap`: same state with `amount + paid` (and KCC20's own borrow rules) |
| `MIN_LIQUIDITY` can never be withdrawn | `DexWithdraw`: `L′ ≥ MIN_LIQUIDITY` |
| Vault look-alikes are useless | Exhaustive scan + `count == 1` + pinned balance + covenant binding of the continuation |
| Vaults cannot be topped up by third parties | `borrow_scheme == BORROW_DISABLED` checked on input, forced on output |
| The configuration (treasury included) never changes, and a forged one is rejected | `config_hash` checked and kept by `delegate` and by every module |
| Modules only serve their AMM, and the AMM only delegates to its modules | Two-way check: `delegate` (committed ids, exactly one module, committed template bound to this AMM), modules (`amm_id` + their own id in `cfg`) |
| Spending the pool for nothing is refused (anti-griefing) | `DexSwap`: exactly one incoming token (and a treasury fee ≥ 1) |
| Three distinct tokens; no double initialization | `init` |

---

## 9. Size and limits

| Contract | Bytecode | State |
|---|---|---|
| `DexAmm` | ~3.2 KB | 69 bytes (5 fields) |
| `DexSwap` | ~17.8 KB | 33 bytes |
| `DexDeposit` | ~21.5 KB | 33 bytes |
| `DexWithdraw` | ~21.2 KB | 33 bytes |

These fit post-Toccata script limits. The **244-item consensus stack limit** drove several choices:
- the configuration commitment (5 state fields);
- every operation in its own module (the swap moved out of `DexAmm`);
- template lengths as untrusted arguments;
- `mul128` limbs written inline;
- `DexSwap` forbids any LP input instead of scanning for the LP vault.

---

## 10. Known limitations and open issues (to resolve during review)

1. **Not audited.** AI-generated first draft.
2. **Code duplication.** `AmmState`, `Config`, `configHash` and the helpers (`mul128`, `requireMulLe`, `scanOwned`, `checkVault`) are copied in several files and must be kept identical by hand (`checkVault` differs on purpose in `DexSwap`: explicit output index).
3. **LP genesis trust.** If `TokenSeed` (not in the provided files) can create several `PublicMint`s for one covenant id, `init` cannot prove that the total LP supply equals `lp_total`. This needs on-chain proof or an off-chain history check.
4. **`init` front-running.** `PublicMint.mint` / `split` are public: anyone can mint or split part of the LP supply before `init`, which makes the pool impossible to initialize (DoS, no theft).
5. **Front-end trust.** Whitelisting of token templates, correct configuration (treasury included) and `modules_hash`, correct genesis construction (single output per covenant id), one official pool per pair, display of only fully consistent pools.
6. **Singleton contention.** One operation per pool per `DexAmm` UTXO, so in practice about one per block. In treasury borrow mode, also one swap per treasury UTXO per block, across all pools of that token.
7. **Treasury key.** The treasury owner cannot be changed. A lost key loses the accumulated fees (not the reserves). A multisig (P2SH) treasury is recommended.
8. **KAS through WKAS.** `MIN_LIQUIDITY` is still to be confirmed; `lp_total` must be at least `2⁶² − 1` (enforced by `init`).
9. **No multi-hop routing in one transaction** through two pools sharing a token has been designed or tested.
10. **Transaction mass.** A swap carries ~3 + 18 KB of covenant scripts plus ~4 KB per token input; a deposit ~3 + 21 KB plus up to 30 token inputs. Mass and storage mass (dust of new UTXOs, including treasury UTXOs) are not yet measured against network limits.
11. **Stack headroom is thin.** Any addition to a module may hit the 244-item limit again.
12. **Untested areas**:
    - arithmetic at the 2⁶² bounds;
    - long sequences of swaps (monotonic `k`);
    - several pools in one transaction;
    - a `PublicMint` present in a DEX transaction.
13. **Genesis-output opcodes.** `OpCovOutputCount` does not see genesis outputs (this was the bug fixed in `init`).

---

## 12. Wrapped Kaspa (WKAS) — `WrappedKaspa.sil`

WKAS is an **ordinary KCC20 token** (`DEX/kcc20.sil`), backed **1:1 by KAS**: 1 WKAS = 1 sompi (8 decimals, like KAS). The `WrappedKaspa` covenant is its "bank":

| Element | Role |
|---|---|
| `WrappedKaspa` (singleton covenant) | Its **UTXO value** holds the KAS backing the WKAS in circulation (cannot be forged). State: `initialized`, `wkas_token_id`, `vault_balance` |
| WKAS vault (KCC20 UTXO) | Owner = the bank (`0x04`), borrow disabled. Holds every WKAS not in circulation. Its balance is pinned in the bank state |

**Why a vault instead of mint / burn.** `kcc20.sil` has no mint and no burn, and its `PublicMint` can be called by anyone. As for the DEX LP token, the **whole WKAS supply** (`total`, e.g. 2.9·10¹⁸ > the ~2.87·10¹⁸ sompi KAS supply, < 2⁶²) is minted **once**, at `init`, into the vault:
- **wrap ("mint")**: the user adds X sompi to the bank; X WKAS leave the vault;
- **unwrap ("burn")**: the user returns X WKAS to the vault; X sompi leave the bank.

**Entrypoints** (`binding = auth, groups = single`):

| Entrypoint | Checks |
|---|---|
| `init` (once) | Not initialized; WKAS `PublicMint` input of `wkas_token_id` with the WKAS template; its continuation ends with `remaining = 0`; its recipient is exactly the vault (`total`, owner = bank, borrow off, `borrow_guard = 0`, PublicMint's `extension_commitment`), bound to `wkas_token_id` |
| `exchange(vault_out)` | Initialized; `vault_balance′ ≠ vault_balance` (no free no-op); **`KAS_out − KAS_in == vault_balance − vault_balance′`**; exhaustive scan: **exactly one** WKAS input owned by the bank, with `amount == vault_balance` and borrow disabled; vault continuation at `vault_out` (same owner, borrow off, same guard and commitment, new balance, WKAS covenant), vault dust kept |

**Invariant** (by induction from `init`): bank value = initial dust + (`total` − `vault_balance`) = initial dust + WKAS in circulation. Every WKAS in circulation is backed by exactly one sompi, and an unwrap can never take the bank below its dust.

**Who receives what** is chosen by the transaction builder. On an unwrap, the returned WKAS come from UTXOs that their owners must sign (KCC20 rules), so only a WKAS holder can unwrap their own WKAS.

**Transactions:**

| | Inputs | Outputs |
|---|---|---|
| Wrap X | `WrappedKaspa`, WKAS vault (leader), user's KAS | `WrappedKaspa′` (value + X), vault′ (balance − X), user's WKAS (X), KAS change |
| Unwrap X | `WrappedKaspa`, WKAS vault (leader), user's WKAS (signed delegates), wallet | `WrappedKaspa′` (value − X), vault′ (balance + X), [WKAS change], user's KAS (X) |

A wrap and a swap can share one transaction (the bank's vault and the pool's WKAS vault are found by owner and do not interfere), so "KAS → token" can be a single user operation. This combination is not tested yet.

**Size:** ~7.5 KB bytecode, 44-byte state.

**Limitations:**
- **Contention**: the bank is a single UTXO, so about one wrap / unwrap per block for the whole network. Several banks sharing the same WKAS token (shards, each backing what it issued) would remove that limit; not part of this draft.
- **Genesis trust**: as for the LP token, the front end must check that the WKAS token has a single `PublicMint` holding the whole supply (`TokenSeed` question), and that `init` cannot be front-run (public `mint` / `split`).
- **WKAS PublicMint in a DEX transaction**: forbidden, as for any pooled token.

---

## 11. Test status

The `test/` folder contains 135 VM tests: 76 functional A/B tests and 59 adversarial security tests (fee bypass, pool drain, LP accounting, economic attacks, cross-contract and malicious-token scenarios, Kaspa execution properties, access control, stateful invariant fuzzing with tens of thousands of VM transactions, an independent review round, and transaction mass against the network limits). The list is in `test/TESTS.md` and the audit report in `test/SECURITY_AUDIT.md`. Its findings are fixed in this version: one critical (a rogue output in a module's genesis group could drain the pool through `delegate`), two medium (shared treasury output; a reserve pushed to 2⁶² froze the pool) and two low (LP supply exhaustion; an unusable treasury accepted at `init`). The tests run inside the SilverScript workspace (see `test/TESTS.md`). In each pair, an honest transaction is accepted by every input (all tokens executed, including the KCC20 borrowed receive), and a variant with one wrong parameter is rejected by the intended contract alone. They cover:
- mint and burn;
- swaps A→B and B→A, no-op and one-sided swaps, a swap without `DexSwap`;
- **the treasury fee**: exact, 1 unit too low, wrong owner, wrong token, overpayment, 1-unit swaps, in both modes (new UTXO and borrow), including a borrow of a UTXO that is not the treasury's;
- vault attacks;
- forged configurations;
- AMM ↔ module links;
- `init`, including `A = B` and `LP = A`;
- mixed token types (2/3, the KaspaRocket 9/10 token, and a 20/20 test variant), and the DEX's own 10-input limit;
- **Wrapped Kaspa**: `init` (whole supply minted into the vault), wrap, unwrap (including all WKAS in circulation), 1 unit too many each way, no-op exchange, vault stolen without the bank, vault look-alikes (wrong balance, exact copy), borrow-enabled vault, double `init`.

All pass. A manual mutation check removes key checks of `DexSwap` and `WrappedKaspa` one by one; each is caught by at least one test, except two redundant ones: the treasury owner check in borrow mode (the successor's state is validated with the treasury owner anyway) and `remaining == total` in the WKAS `init` (implied by "minted = total and remaining becomes 0").

Passing tests do not prove security. They only show that the scenarios listed behave as intended.
