# DEX SilverScript contracts

A constant-product AMM for **token A / token B** pairs (KCC20 / KCC20), written in [SilverScript](https://github.com/kaspanet/silverscript) for Kaspa covenants.

Uploaded by **La Gauffre**.

> ## ⚠️ AI-generated first draft — not audited, not for production
>
> **The contracts and this document were produced by an AI assistant.** They are a **first draft**.
>
> - They have **not been audited**. They have only been exercised by a small VM test suite (65 tests in the development workspace, not published here).
> - They **must be reviewed several times**, by several people, before they can be considered final. Both the logic and the code need human review, especially the KCC20 interactions, the 128-bit arithmetic, the configuration commitment, the genesis / `init` flow and every "who may spend what" rule.
> - **Do not deploy them or use them with real funds** until that review is complete and the open issues listed in §10 are resolved.
>
> This draft has already had one real bug, found by the tests: an earlier `init` used `OpCovOutputCount` on genesis outputs and could never succeed. Expect more.

## Files

| File | Role |
|---|---|
| `DexAmm.sil` | Core of a pool: state (configuration commitment + accounting), owns vault A, vault B and the LP vault. Entrypoints `init`, `swap`, `liquidity` |
| `DexDeposit.sil` | Liquidity deposit module: LP issued from the LP vault |
| `DexWithdraw.sil` | Liquidity withdrawal module: LP returned to the LP vault |
| `DexGovernance.sil` | Protocol fee settings of the whole DEX (treasury address, fee per swap), changed by an admin key |

**Note on paths.** Paths such as `DEX/test/…`, `DEX/ARCHITECTURE.md`, `DEX/kcc20.sil` or `DEX/contrats/…` below refer to the development workspace. Only the three contracts and this README are published in this repository. The token standard (`kcc20.sil`, `mint.sil`) is not included.

**KAS.** Pools are token/token only. Trading KAS is planned later through a wrapped-KAS token (WKAS, 1:1, its own contract). It is not part of this draft.

---

# Execution logic

## 1. Scope

A constant-product AMM for one **token A / token B** pair per pool (both KCC20). It supports:

| Feature | Where |
|---|---|
| Swap A ⇄ B | `DexAmm.swap` |
| Add liquidity (LP tokens issued) | `DexAmm.liquidity` + `DexDeposit.deposit` |
| Remove liquidity (LP tokens returned) | `DexAmm.liquidity` + `DexWithdraw.withdraw` |
| Protocol fee settings | `DexGovernance` (admin) + `DexAmm.syncFees` (copy into a pool) |

**Fees of a swap:**
- **LP fee: 0.5 %** (`fee_bps = 50`) of the token that comes **in**, kept in that token's reserve. It pays the liquidity providers.
- **Protocol fee: 5 KAS** (configurable) paid to the protocol treasury, **once per swap transaction**. Deposits and withdrawals pay no protocol fee.

**Token standard**: only `DEX/kcc20.sil` (KCC20 reference) and `DEX/mint.sil` (`PublicMint`).

**Front-end conventions (not enforceable on-chain).** A contract cannot see other pools, so these are front-end / indexer rules:
- one official pool per pair;
- canonical ordering of the pair (e.g. `token_a_id < token_b_id`).

`A ≠ B`, `LP ≠ A` and `LP ≠ B` **are** checked on-chain, in `init`.

---

## 2. Facts about the token standard that the design relies on

| Fact (from `DEX/kcc20.sil` / `DEX/mint.sil`) | Consequence |
|---|---|
| `transfer` enforces `output_total == input_total` and `amount >= 0`. There is no mint and no burn in the token. | Burning LP is impossible, and minting is only possible through `PublicMint`. |
| `PublicMint.mint` and `PublicMint.split` have **no caller restriction**. | A live LP `PublicMint` would let anyone mint LP. The whole LP supply is therefore minted **once**, at `init`, into a vault (pre-minted LP). |
| A UTXO with `owner_scheme = 0x04` (covenant id) is released whenever `OpCovInputCount(owner) > 0`. | All three vaults are released whenever `DexAmm` is an input, so **every** `DexAmm` path must constrain or forbid them. |
| Anyone can create a KCC20 UTXO *displaying* `owner = X`. | A UTXO "owned by the AMM" proves nothing. Vaults are identified by an **exhaustive scan** plus a **balance pinned in the AMM state**. |
| Borrow path: a third party may top up a borrow-enabled UTXO as leader. | Vaults must have `borrow_scheme = BORROW_DISABLED`. This is checked on every use. |
| The first token input is the `transfer` leader. Its `next_states` define **all** outputs of that token. All `extension_commitment` values must match. | Transaction builders must order inputs and outputs accordingly. Vault continuations copy the vault's `extension_commitment`. |
| Token "types" differ only by `MAX_DELEGATES` / `MAX_TOKEN_OUTPUTS`. That changes the template hash and suffix length, never the state layout. | One set of DEX contracts serves every type, and A and B may be of different types. Only their template hashes (committed) and prefix / suffix lengths (arguments) vary. |
| `PublicMint` shares its token's covenant id. | A `PublicMint` input of A or B makes the vault scan fail (template mismatch), so it must never be part of a DEX transaction. |

---

## 3. Components of a pool

| # | Component | Kind | Holds | Spending paths |
|---|---|---|---|---|
| 1 | `DexAmm` | Singleton covenant | Config commitment + accounting, owns the three vaults | `init`, `swap`, `liquidity` |
| 2 | `DexDeposit` | Singleton covenant | Deposit logic | `deposit` |
| 3 | `DexWithdraw` | Singleton covenant | Withdrawal logic | `withdraw` |
| 4 | Vault A | KCC20 UTXO (token A) | Reserve A. `owner = DexAmm`, `0x04`, borrow off | KCC20 `transfer` / `transfer_delegator` |
| 5 | Vault B | KCC20 UTXO (token B) | Reserve B. Same | KCC20 |
| 6 | LP vault | KCC20 UTXO (LP token) | Unissued LP. Same | KCC20 |
| 7 | `DexGovernance` | Singleton covenant, **one for the whole DEX** | `admin`, `treasury_hash`, `protocol_fee` | `update` (admin signature, `SIGHASH_ALL` only), `sync` (anyone, state unchanged, pays the protocol fee) |

All covenant entrypoints are declared `#[covenant(binding = auth, from = 1, to = 1, groups = single)]`. This means:
- each continues as **exactly one** output with its own template;
- no second UTXO with the same covenant id can be continued in the same transaction;
- the compiler-generated wrapper validates that continuation's state.

Each pool has its **own** LP token (own covenant id). LP tokens of different pools are not interchangeable.

KAS are only used for network fees and the dust of each UTXO.

### 3.1 State and configuration commitment

**`DexAmm` state** (5 fields; copied verbatim as `AmmState` in `DexDeposit` / `DexWithdraw`):

| Field | Meaning | Mutable? |
|---|---|---|
| `config_hash` | Commitment to the frozen configuration (below) | Once, by `init` (records the module ids) |
| `reserve_a`, `reserve_b` | Exact balances of vault A and vault B | Swap, deposit, withdraw |
| `lp_vault` | Exact balance of the LP vault | Deposit, withdraw |
| `lp_supply` | LP issued: circulating + `MIN_LIQUIDITY` | Deposit, withdraw |

**Configuration** (`struct Config`, passed as an **argument** to every entrypoint and checked against `config_hash`):

```
config_hash = blake3(token_a_id ‖ token_b_id ‖ lp_token_id ‖ deposit_id ‖ withdraw_id
                     ‖ token_a_hash ‖ token_b_hash ‖ modules_hash
                     ‖ governance_id ‖ treasury_hash ‖ (protocol_fee as byte[8]))
```

| Config field | Meaning |
|---|---|
| `token_a_id`, `token_b_id`, `lp_token_id` | Covenant ids of the three tokens |
| `deposit_id`, `withdraw_id` | Covenant ids of the modules (**zero before `init`**: that is what "not initialized" means) |
| `token_a_hash`, `token_b_hash` | KCC20 template hashes of A and B |
| `modules_hash` | `blake3(deposit_hash ‖ withdraw_hash)`, the expected module templates |
| `governance_id` | Covenant id of `DexGovernance` |
| `treasury_hash` | `blake3(scriptPubKey)` of the treasury (any script type). **Updated only by `syncFees`** |
| `protocol_fee` | Sompi the treasury must receive per swap transaction. **Updated only by `syncFees`** |

**Why a commitment instead of fields?** With the configuration stored in clear (13 state fields, copied several times by the covenant wrapper), `swap` exceeded the **244-item consensus stack limit** as soon as it had to check two vaults. Committing it reduces the state to 5 fields. The configuration is public data, which any client can rebuild from the `init` transaction.

**Template lengths** (`prefix_len` / `suffix_len` of A and B) are neither stored nor committed. They are passed as arguments, and they need no trust: the template **hash** commits to the prefix and suffix bytes, so wrong lengths make the templated read or check fail.

**Compile-time parameters of `DexAmm`**, identical for every pool: LP KCC20 template (`lp_prefix_len`, `lp_suffix_len`, `lp_hash`), LP PublicMint template (`pm_*`), `DexGovernance` template (`gov_*`), `fee_bps` (50 = 0.5 %).

**`DexDeposit` / `DexWithdraw`**: a single state field, `amm_id`, frozen from birth. Compile-time parameters: the `DexAmm` template and the LP KCC20 template.

### 3.2 Why there is no circular dependency

A KIP-20 covenant id is `hash(authorizing outpoint, the group's outputs incl. scriptPubKey)`, and the scriptPubKey contains the state. Two covenants therefore cannot embed each other's ids at creation. The draft breaks the cycle as follows:

1. `DexAmm` is created first, with a configuration whose module ids are zero.
2. The modules are created **during `DexAmm.init`**, with `amm_id` already in their state. Their ids only depend on their own outputs, so they are computable.
3. `init` checks each module output (template and `amm_id`), then commits the module ids in the new `config_hash`.
4. **Template hashes** are not circular either. Module hashes live in `DexAmm`'s **state** (inside the config commitment). `DexAmm`'s hash lives in the modules' **code**. `DexAmm`'s code does not depend on them.

At every liquidity operation, the link is verified **in both directions**: the AMM requires its designated module, and the module requires that the AMM's committed configuration designates it.

---

## 4. Trust model: who verifies what

```
Vault A  ──owner──▶
Vault B  ──owner──▶ DexAmm
LP vault ──owner──▶   │
                      ├── swap       : verifies everything itself; LP vault, Deposit, Withdraw forbidden
                      └── liquidity  : requires Deposit XOR Withdraw
                                            │
                                 (they verify EVERYTHING: configuration,
                                  three vaults, AMM output state)
```

**Rule:** every covenant that releases value must either verify the economics itself, or require the presence of a covenant that does.

A covenant cannot see which entrypoint another covenant selected, only that it is present. That is why `DexDeposit` and `DexWithdraw` have exactly **one** path: their presence is proof that their logic runs.

| Covenant / path | Requires present | Forbids | Verifies itself |
|---|---|---|---|
| `DexAmm.swap` | Vault A, vault B, a treasury output | `DexDeposit`, `DexWithdraw`, **any** LP input | Config (hash, frozen, initialized), protocol fee, both vaults, swap formula |
| `DexAmm.syncFees` | `DexGovernance` | Vaults A / B / LP, `DexDeposit`, `DexWithdraw` | Config hash; new config = old one with the governance's treasury and fee, and different from the old one; accounting unchanged |
| `DexGovernance.update` | Admin signature, **`SIGHASH_ALL` only** | — | New settings (fee ≥ 0) |
| `DexGovernance.sync` | A treasury output (≥ `protocol_fee`) | — | State unchanged |
| `DexAmm.liquidity` | Exactly one of `DexDeposit` / `DexWithdraw` | — | Config (hash, frozen, initialized), own dust |
| `DexDeposit.deposit` | `DexAmm` whose config designates it, the three vaults | `DexWithdraw` | Config hash, AMM output state, three vaults, deposit formula |
| `DexWithdraw.withdraw` | `DexAmm` whose config designates it, the three vaults | `DexDeposit` | Config hash, AMM output state, three vaults, withdrawal formula |
| `DexAmm.init` | LP `PublicMint` input | Module ids already set | `A ≠ B ≠ LP`, module geneses, new config commitment, full LP mint into the LP vault |

---

## 5. Shared building blocks

### 5.1 Vault identification: `scanOwned` + `checkVault`

Used by `swap` (vaults A and B) and by both modules (vaults A, B and LP).

1. `OpCovInputCount(token) <= MAX_KCC20_SCAN` (10), so the scan is never truncated.
2. Read **every** input of that covenant with the token's KCC20 template. Count those with `owner == DexAmm` and `owner_scheme == 0x04`.
3. Require **exactly one**. Zero means the vault is missing; two or more means an injected look-alike.
4. Require `amount == expected` (the balance pinned in AMM state) and `borrow_scheme == BORROW_DISABLED`.
5. **Builder rule:** the vault continuation is the **first output of its token** (`OpCovOutputIdx(token, 0)`), i.e. the first entry of the token leader's `next_states`. The index is derived rather than passed, which saves stack items.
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

Supported balances: `< 2⁶²` (≈ 4.6·10¹⁸ base units) per reserve.

### 5.3 Fees

**LP fee.** `feeOn(x) = ceil(x · fee_bps / 10000)` with `fee_bps = 50` (0.5 %), computed without overflow. It is only applied to the token that **enters** the pool, and it stays in that token's reserve, so `A·B` strictly grows and LPs earn it.

**Protocol fee.** Every `swap` requires an output (index passed as `treasury_out`) with `blake3(scriptPubKey) == cfg.treasury_hash` and `value ≥ cfg.protocol_fee` (5 KAS at launch). Several pools swapped in the same transaction may point at the same output, so the fee is due once per transaction. Deposits and withdrawals pay no protocol fee.

**Changing the protocol fee.** The settings live in `DexGovernance`, a single covenant for the DEX.
- The admin changes them with `update` (Schnorr signature). The admin key itself can be replaced the same way. The signature must use **`SIGHASH_ALL`**: with `SIGHASH_NONE` or `SINGLE`, the outputs (hence the new settings) would not be signed, and anyone could replay the signature with settings of their choice.
- Each pool keeps a copy in its configuration and refreshes it with `DexAmm.syncFees`. This entrypoint requires `DexGovernance` as an input (spent through `sync`, which keeps its state identical), reads its state with its template, and writes exactly its values. Anyone can trigger a sync. Until a pool is synced, it keeps charging its previous settings.
- **Anti-griefing.** Every spend moves a covenant UTXO and invalidates the transactions built on the previous one. So:
  - `syncFees` is refused when nothing changes (`config_hash′ ≠ config_hash`). Otherwise anyone could block a pool's swaps for the price of a network fee;
  - `DexGovernance.sync` must pay the protocol fee to the treasury, which makes blocking the admin's `update` costly. Several pools can be synced in one transaction for a single fee.
- Why not read `DexGovernance` on every swap? Kaspa has no read-only inputs: reading it means spending it, so a single UTXO would serialize **every** swap of the DEX (about one per block for all pools).

---

## 6. Execution flows

Notation: `A` = `reserve_a`, `B` = `reserve_b`, `L` = `lp_supply`, `V` = `lp_vault`. A prime (′) means "after". `cfg` is the configuration argument.

### 6.1 Pool genesis (2 transactions)

**Tx 1 — create `DexAmm`.** The front end creates the UTXO with `config_hash` = commitment of the configuration with **zero** module ids, `lp_vault = lp_total`, and zero reserves and supply.

Separately, the LP token must exist with a `PublicMint` holding `remaining = mint_amount = lp_total`.

**Tx 2 — `DexAmm.init`.**

| Inputs | Outputs |
|---|---|
| 0 `DexAmm`, `init` | 0 `DexAmm′` (config_hash with module ids) |
| 1 LP `PublicMint`, `mint` | 1 `DexDeposit` genesis (authorized by input 2) |
| 2, 3 funding inputs | 2 `DexWithdraw` genesis (authorized by input 3) |
| | 3 `PublicMint′` (`remaining = 0`), authorized by input 1 |
| | 4 LP vault (`lp_total`, owner = AMM), authorized by input 1 |

`DexAmm.init` checks, in order:
1. `configHash(cfg) == config_hash`, `cfg.deposit_id == 0`, `cfg.withdraw_id == 0` (not initialized), own dust kept.
2. `token_a_id ≠ token_b_id`, `lp_token_id ≠ token_a_id`, `lp_token_id ≠ token_b_id`, `0 ≤ fee_bps < 10000`, `lp_vault > 0`.
3. Accounting: `A′ = B′ = 0`, `V′ = V`, `L′ = 0`.
4. `blake3(deposit_hash ‖ withdraw_hash) == cfg.modules_hash` (hashes passed as arguments).
5. Each module output: `validateOutputStateWithTemplate(out, { amm_id: this AMM }, prefix, suffix, hash)`. That is the right template **and** a pointer to this AMM.
6. The two module ids (`OpOutputCovenantId`) are distinct and non-zero, and `config_hash′` is the commitment of `cfg` with these ids.
7. LP mint:
   - `OpInputCovenantId(pm_in) == cfg.lp_token_id`;
   - the `PublicMint` state has `kcc20_template == lp_hash` and `remaining == lp_total`;
   - its continuation (auth-output 0) has `remaining = 0`, which excludes `split`, since a split keeps at least half;
   - its recipient (auth-output 1) is exactly the LP vault: `lp_total`, owner = this AMM, `0x04`, borrow off, `borrow_guard = 0`, the PublicMint's `extension_commitment`, bound to `lp_token_id`.

`PublicMint.mint` runs too and enforces its own rules. KIP-20 genesis ids are recomputed by the VM. A wrong id rejects the whole transaction.

After `init`, **vault A and vault B** (amount 0, owner = AMM, borrow off, each token's `extension_commitment`) must be created by any transfer of each token before the first deposit. A zero-balance look-alike is worthless.

### 6.2 Swap (A → B; B → A is symmetric)

| Inputs | Outputs |
|---|---|
| 0 `DexAmm`, `swap(newStates, cfg, treasury_out, a_pl, a_sl, b_pl, b_sl)` | 0 `DexAmm′` |
| | treasury (≥ `protocol_fee`) at `treasury_out` |
| vault A (A leader, witness `0x00`) | vault A′ (A + x), **first A output** |
| trader's A UTXOs (signed delegates) | [A change] |
| vault B (B leader) | vault B′ (B − y), **first B output** |
| wallet (network fee) | trader's B (y) |

**`DexAmm.swap`** checks:
1. `configHash(cfg) == config_hash`, `config_hash′ == config_hash`, `cfg.deposit_id ≠ 0` (initialized), own dust kept;
2. `V` and `L` unchanged, `L > 0` (pool seeded);
3. `OpCovInputCount(cfg.deposit_id) == 0` and `OpCovInputCount(cfg.withdraw_id) == 0`;
4. `OpCovInputCount(cfg.lp_token_id) == 0`: no LP input at all, so the LP vault cannot be smuggled out;
5. protocol fee: `blake3(outputs[treasury_out].scriptPubKey) == cfg.treasury_hash` and `value ≥ cfg.protocol_fee`;
6. `A_adj = A′ − fee(A′ − A)` if A came in, otherwise `A′`. Same for `B_adj`. Both must be > 0;
7. `A · B ≤ A_adj · B_adj` (128-bit);
8. `checkVault` on vault A (`A → A′`) and vault B (`B → B′`).

The KCC20 leaders (conservation, released because the AMM is present) and the delegates (owner signatures) run too.

### 6.3 Deposit (LP issued from the LP vault)

| Inputs | Outputs |
|---|---|
| 0 `DexAmm`, `liquidity(newStates, cfg)` | 0 `DexAmm′` |
| 1 `DexDeposit`, `deposit(newStates, cfg, A′, B′, V′, L′, a_pl, a_sl, b_pl, b_sl)` | 1 `DexDeposit′` |
| vault A (A leader) | vault A′ (A + da) |
| depositor's A (signed delegate) | vault B′ (B + db) |
| vault B (B leader) | LP vault′ (V − dl) |
| depositor's B (signed delegate) | depositor's LP (dl) |
| LP vault (LP leader) | [A / B change] |
| wallet (network fee) | |

- **`DexAmm.liquidity`**: config checks as in swap, then `count(cfg.deposit_id) + count(cfg.withdraw_id) == 1`.
- **`DexDeposit.deposit`**:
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
| 0 `DexAmm`, `liquidity` | 0 `DexAmm′` |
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

### 6.5 Protocol fee update

**Tx 1 — `DexGovernance.update`** (admin signature): new treasury and/or fee, possibly a new admin.

**Tx 2..n — `DexAmm.syncFees`**, once per pool (by anyone):

| Inputs | Outputs |
|---|---|
| 0 `DexAmm`, `syncFees(newStates, cfg)` | 0 `DexAmm′` (new config_hash) |
| 1 `DexGovernance`, `sync(newStates, treasury_out)` | 1 `DexGovernance′` (identical) |
| wallet (protocol + network fees) | treasury (≥ governance `protocol_fee`) at `treasury_out` |
| | (more `DexAmm` pools may be synced in the same transaction) |

`DexAmm.syncFees` checks: config hash, pool initialized, own dust; accounting unchanged; **no** input of A, B, LP, `DexDeposit` or `DexWithdraw`; exactly one `DexGovernance` input, read with the governance template; new `config_hash` = old configuration with the governance's `treasury_hash` and `protocol_fee`, and **different** from the old one.

---

## 7. Transaction-builder rules

1. **Token leaders.** For each token, the first input of that token is the KCC20 leader, and its `next_states` list **every** output of that token, in output order. A vault can be the leader (witness = single byte `0x00`).
2. **Vault first.** Each vault continuation must be the **first output of its token**.
3. **Token limits.** With the 2-delegate / 3-output type, each operation fits in ≤ 3 inputs and ≤ 3 outputs per token.
4. **Configuration argument.** Pass the pool's real `Config` (rebuildable from the `init` and latest `syncFees` transactions). Any other value fails the hash check.
5. **Protocol fee (swap).** Add an output paying at least `protocol_fee` to the treasury, and pass its index as `treasury_out`. One output can serve several pools of the same transaction.
6. **No `PublicMint`** of A or B in a DEX transaction (§2).
7. **Slippage.** Each transaction spends one specific `DexAmm` UTXO. If anything else touches the pool first, the transaction becomes invalid.
8. **Genesis ids** of the modules must be computed exactly as KIP-20 does (outpoint of the authorizing input, output index, value, scriptPubKey).

---

## 8. Security invariants and where they are enforced

| Invariant | Enforced by |
|---|---|
| The LP supply is fixed forever after `init` | `init`: PublicMint emptied (`remaining = 0`), whole supply in the vault |
| LP leave the vault only against a proportional deposit of A **and** B | `DexDeposit` formula + `checkVault(LP)`. `swap` forbids LP inputs. `liquidity` requires a module |
| Reserves leave only against returned LP | `DexWithdraw` formula + `checkVault` (A, B) |
| `x·y` never decreases on a swap | `DexAmm.swap`, 128-bit check |
| `MIN_LIQUIDITY` can never be withdrawn | `DexWithdraw`: `L′ ≥ MIN_LIQUIDITY` |
| Vault look-alikes are useless | Exhaustive scan + `count == 1` + pinned balance + covenant binding of the continuation |
| Vaults cannot be topped up by third parties | `borrow_scheme == BORROW_DISABLED` checked on input, forced on output |
| The configuration never changes, and a forged one is rejected | `config_hash` checked and kept in every `DexAmm` path. The modules check it too and keep it in the AMM output |
| Modules only serve their AMM, and the AMM only delegates to its modules | Two-way check: `liquidity` (committed ids), modules (`amm_id` + `cfg.deposit_id` / `cfg.withdraw_id`) |
| Three distinct tokens; no double initialization | `init` |
| Every swap pays the protocol fee to the configured treasury | `DexAmm.swap` (hash of the output script + amount) |
| Only the admin changes the protocol fee; pools can only copy the official values | `DexGovernance.update` (`SIGHASH_ALL` signature), `DexGovernance.sync` (state unchanged), `DexAmm.syncFees` (reads the governance input) |
| Spending a covenant for nothing is refused or costly (anti-griefing) | `DexAmm.syncFees` (config must change), `DexGovernance.sync` (pays the protocol fee) |

---

## 9. Size and limits

| Contract | Bytecode | State |
|---|---|---|
| `DexAmm` | ~18.4 KB | 69 bytes (5 fields) |
| `DexDeposit` | ~21.5 KB | 33 bytes |
| `DexWithdraw` | ~21.2 KB | 33 bytes |
| `DexGovernance` | 736 bytes | 75 bytes |

These fit post-Toccata script limits. The **244-item consensus stack limit** drove several choices:
- the configuration commitment (5 state fields instead of 13);
- template lengths as untrusted arguments;
- vault continuation index derived (`OpCovOutputIdx(token, 0)`);
- `mul128` limbs written inline;
- `swap` forbids any LP input instead of scanning for the LP vault.

---

## 10. Known limitations and open issues (to resolve during review)

1. **Not audited.** AI-generated first draft.
2. **Code duplication.** `AmmState`, `Config`, `configHash` and the helpers (`mul128`, `requireMulLe`, `scanOwned`, `checkVault`) are copied in three files and must be kept identical by hand.
3. **LP genesis trust.** If `TokenSeed` (not in the provided files) can create several `PublicMint`s for one covenant id, `init` cannot prove that the total LP supply equals `lp_total`. This needs on-chain proof or an off-chain history check.
4. **Front-end trust.** Whitelisting of token templates, correct configuration and `modules_hash`, correct genesis construction, one official pool per pair, display of only fully consistent pools.
5. **Singleton contention.** One operation per pool per `DexAmm` UTXO, so in practice about one per block.
6. **No KAS trading yet** (WKAS planned). `MIN_LIQUIDITY` and `lp_total` values still to be decided.
7. **Protocol fee propagation.** After a governance update, each pool keeps charging its old settings until someone runs `syncFees` on it. The front end (or a bot) should sync every pool.
8. **Single admin key.** It is a single point of failure: a lost key freezes the settings, and a stolen key can redirect the protocol fee (not the reserves). A multisig would be safer.
9. **Stack headroom is thin.** Any addition to `swap` or to the modules may hit the 244-item limit again.
10. **Untested areas**:
   - arithmetic at the 2⁶² bounds;
   - long sequences of swaps (monotonic `k`);
   - several pools in one transaction;
   - a `PublicMint` present in a DEX transaction.
11. **Genesis-output opcodes.** `OpCovOutputCount` does not see genesis outputs (this was the bug fixed in `init`).

---

## 11. Test status

The development workspace (`DEX/test/`) contains 65 A/B VM tests. In each pair, an honest transaction is accepted by every input (all tokens executed), and a variant with one wrong parameter is rejected by the intended contract alone. They cover:
- mint and burn;
- swaps A→B and B→A;
- vault attacks;
- forged configurations;
- AMM ↔ module links;
- `init`, including `A = B` and `LP = A`;
- the protocol fee (amount, address, after a sync) and the governance (`update`, `sync`, `syncFees`), including the `SIGHASH_ALL` rule for the admin and the anti-griefing rules;
- **mixed token types**: A and B of different KCC20 types (2/3, the KaspaRocket 9/10 token, and a 20/20 test variant), up to 10 inputs of one token, and the DEX's own 10-input limit (11 inputs of a 20/20 token are rejected by `DexAmm`, not by the token).

All pass.

Passing tests do not prove security. They only show that the scenarios listed behave as intended.
