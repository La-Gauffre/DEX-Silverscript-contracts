# Security audit — KCC20 DEX and Wrapped Kaspa (SilverScript)

Security tests were developed and executed with AI assistance.

**Scope:** `DEX/contrats/DexAmm.sil`, `DexSwap.sil`, `DexDeposit.sil`, `DexWithdraw.sil`, `WrappedKaspa.sil`, and their interaction with the token standard `DEX/kcc20.sil` (KCC20 reference) and `DEX/mint.sil` (PublicMint).
**Test environment:** `DEX/test/` (crate `dex-vm-tests`), Kaspa script engine `kaspa-txscript` with covenants enabled (rusty-kaspa rev `a41a333`), every input of every transaction executed.
**Result (after fixes):** 135 tests, all pass. All findings with a contract fix are fixed: F1 and F4 (first round), R1 (CRITICAL), R2 and R3 (second round). Their proofs of concept are regression tests: before the R1–R3 fixes, 131 / 135 passed. Fuzzing: 41 016 VM transactions in the second campaign (7 seeds) and 4 253 after the R1–R3 fixes, no invariant violated.

| Severity | Count | Findings |
|---|---|---|
| CRITICAL | 1 | R1 — a rogue output in a module's genesis group lets anyone drain the pool — **fixed** |
| HIGH | 0 | — |
| MEDIUM | 2 | F1 — one treasury output can be shared by several pools (treasury fee under-payment) — **fixed** · R2 — a reserve pushed to ≥ 2⁶² freezes the pool — **fixed** |
| LOW | 4 | F2 — `init` front-running (DoS) · F3 — assets sent to a pool covenant outside its vaults are unprotected · F4 — exhaustion of the pre-minted LP supply blocks deposits — **fixed** · R3 — `init` accepts an unusable treasury — **fixed** |
| INFORMATIONAL | 10 | I1–I10 |

**Correction of the first-round conclusion.** The first round stated that no path let an unauthorized party drain a pool. That was wrong: finding R1, found by an independent second review and confirmed on the VM, is such a path. With the R1 fix applied, no path was found that lets an unauthorized party drain a pool, withdraw more than its LP share, mint LP or WKAS without backing, or redeem collateral twice.

---

## 1. Architecture overview

| Contract | Kind | Holds | Entrypoints |
|---|---|---|---|
| `DexAmm` | Singleton covenant, one per pool | `config_hash`, `reserve_a`, `reserve_b`, `lp_vault`, `lp_supply`; owns 3 KCC20 vaults | `init`, `delegate` |
| `DexSwap` | Singleton covenant, one per pool | `amm_id` | `swap` |
| `DexDeposit` | Singleton covenant, one per pool | `amm_id` | `deposit` |
| `DexWithdraw` | Singleton covenant, one per pool | `amm_id` | `withdraw` |
| Vault A / B / LP | KCC20 UTXOs owned by `DexAmm` (owner scheme `0x04`), borrow disabled | Reserves A, B; unissued LP | KCC20 `transfer` / `transfer_delegator` |
| `WrappedKaspa` | Singleton covenant (bank) | Its UTXO value = KAS collateral; `vault_balance`; owns the WKAS vault | `init`, `exchange` |

**Asset flows:**
- **Swap**: trader → vault x (Δx), vault y → trader, trader → treasury (0.3 % of Δx, in x).
- **Deposit**: user → vaults A and B; LP vault → user.
- **Withdrawal**: user LP → LP vault; vaults A and B → user.
- **Wrap**: user KAS → bank value; WKAS vault → user.
- **Unwrap**: the reverse.

**Authorization chain.** A KCC20 UTXO owned by a covenant id is released whenever that covenant is an input. `DexAmm.delegate` requires exactly one of its three modules, and the module checks everything for its operation:
- the committed configuration;
- the AMM output state;
- vault identity (exhaustive scan, exactly one, pinned balance, borrow off) and the vault continuations;
- the formulas, computed exactly in 128 bits;
- for a swap, the treasury fee.

There is **no admin, owner, pause, rescue, upgrade or oracle**.

## 2. Threat model

**Attacker capabilities:**
- builds arbitrary transactions: inputs, outputs, covenant arguments, ordering;
- owns any number of wallets and any amount of standard tokens;
- creates arbitrary KCC20 UTXOs displaying any owner;
- can deploy its own pools and tokens, including malicious token templates;
- submits `init` before the deployer;
- observes the mempool and can front-run.

**Trusted:**
- the Kaspa consensus and script engine;
- the KCC20 template whitelist and the deployment tooling (correct `config_hash`, geneses with a single output per covenant id, the whole LP / WKAS supply in one PublicMint);
- the treasury key holder (only for the fees it receives).

**Security boundaries:**
- a covenant can only read the state of **inputs**;
- the covenant id lineage is unforgeable;
- KCC20 enforces conservation, owner signatures, the leader / delegate rules and the borrowed-receive rules;
- the script stack limit is 244 items.

## 3. Attack surface and results

| Area | Vectors tested | Result |
|---|---|---|
| **Pool drain** | Swap output +1, no LP fee, both sides out, no-op; vault copies (wrong balance, exact balance), second vault, borrow-enabled vault, stale state; another pool's vault; LP vault in a swap; reserves without module; withdrawals beyond the LP value, below `MIN_LIQUIDITY`, before any deposit; foreign LP; draining both reserves | All refused |
| **LP accounting** | +1 LP on first and later deposits; `lp_supply′` ±1 on deposit and withdrawal; one-sided deposit; mint without module; PublicMint not emptied, LP minted to a third party | All refused. Accounting invariant held across 4 433 fuzzed transactions |
| **Fees** | Fee −1, fee on a smaller base, wrong owner, wrong token, `treasury_out` = vault or trader output, borrow of a non-treasury UTXO, borrow declared as new UTXO, zero fee on dust swaps, splitting, LP fee skipped with treasury overpayment, forged configuration | All refused. F1 (one output shared by two pools) was accepted before the fix and is refused since |
| **Wrapped Kaspa** | WKAS without collateral (wrap +1, wrap + swap with 1 sompi missing), unwrap +1 sompi, no-op, vault stolen without the bank, vault copies, borrow-enabled vault, double init, init into an attacker vault, exchange before init | All refused. Collateral = circulating WKAS across 2 000 fuzzed transactions |
| **Access control** | `init` with a forged treasury, rewritten treasury, swapped module templates, LP = token B, double init; modules spent without their AMM; entrypoint inventory | All refused; no privileged entrypoint exists |
| **Kaspa execution** | 132 signature-script argument mutations; foreign signatures; dust skimming on the AMM, module and vault; stale state; mixed token types and input limits | All refused (one harmless mutation, explained) |
| **Cross-contract** | Pool A ↔ pool B isolation, malicious token isolation, stray assets, wrap + swap composition | Isolation holds; F3; composition works |

### Vectors that do not apply to this execution model

| Vector (EVM) | Why it does not apply, and what replaces it |
|---|---|
| Reentrancy, callbacks | Scripts do not call each other. Each input's script validates the **whole** transaction independently. The analogue is **multi-input composition** (several covenants and pools in one tx), which is tested (FS1, FS2, CC1, CC5) |
| Flash loans | No borrowing within a transaction. Atomic composition exists but is validated per covenant on the final outputs (CC5, FS1/FS2) |
| Approvals / allowances | None. Spending a token UTXO requires its owner's signature or its owning covenant (KX2, LQ4, W5B) |
| Fee-on-transfer, rebasing, hooks | KCC20 behaviour is defined by its template, committed by hash in the pool configuration (TC3). A non-conforming template can only affect a pool that lists it (I1) |
| Price oracle manipulation | No oracle: prices come only from the pool's own pinned reserves |
| Replay, nonces | A UTXO can be spent once. A transaction built on a previous pool state is invalid (KX6) |
| Sandwich / front-running | A transaction spends one specific pool UTXO. If another operation touches the pool first, the victim's transaction becomes **invalid** instead of executing at a worse price. Front-running can therefore cause failures (griefing, paid by the attacker's fees and swap fees), not price extraction |
| Admin key compromise | No admin key. The treasury key only controls the fees it already received (I6) |

## 4. Findings

### F1 — MEDIUM — One treasury output can satisfy several pools (treasury fee under-payment) — FIXED

- **Affected:** `DexSwap.checkTreasury`.
- **Root cause:** the treasury output is designated by an index passed as an argument (`treasury_out`). The contract checks that this output has the expected state and amount, but nothing ties the output to **this** pool. When two pools of the same transaction receive the same token x, both `DexSwap` instances can reference the same treasury output, and each one sees an amount ≥ its own fee.
- **Attack (FS2):** in one transaction, swap Δ₁ of token A in pool (A, B) and Δ₂ of A in pool (A, C). Create a single treasury output of `max(fee₁, fee₂)` and pass its index to both modules. Measured: **3 000 000 A paid instead of 4 500 000 A**.
- **Impact:** the treasury loses `min(fee₁, fee₂)` per such transaction, up to 0.3 % of the smaller swap. LPs and reserves are not affected. With the 2 / 3 token type, the honest version (two treasury outputs, 4 outputs of A) does not even fit in the token's output limit, while the cheating version does.
- **Proposed fix** (needs authorization, small change in `DexSwap`): bind the treasury output to the pool's **own** vault output of the incoming token, which is unique per pool:
  - new-UTXO mode: `require(treasury_out == vault_x_out + 1)`;
  - borrow mode: `require(treasury_out == vault_x_out − 1)`. KCC20 already makes the borrowed successor the first output of the token, and the vault must follow it.

  Two pools have distinct vault outputs, so they can no longer share a treasury output. The transaction layout already used by the tests matches this rule.
- **Fix applied:** exactly the rule above, in `DexSwap.checkTreasury` (new argument `vault_out`). FS2 now passes, the two-pool control FS1 (each pool's treasury right after its own vault) is accepted, and removing the rule makes FS2 fail again (mutation check). Cost: +88 bytes of bytecode, still under the stack limit.

### F2 — LOW — `init` front-running (denial of service)

- **Affected:** deployment flow of `DexAmm.init` (and likewise `WrappedKaspa.init`).
- **Root cause:** `PublicMint.mint` and `split` (`DEX/mint.sil`) accept any caller. Between the creation of the LP (or WKAS) PublicMint and `init`, anyone can split or partially mint it. `init` then fails, because it requires `remaining == total` and ends at 0.
- **Reproduction:** AC8 (a split without signature is accepted, and `init` is then refused).
- **Impact:** the pool or bank cannot be initialized and must be redeployed with a new token. No funds are lost.
- **Mitigation:** create the PublicMint and run `init` in the shortest possible window (ideally chained transactions submitted together). Alternatively, use an issuance actor whose `mint` is restricted (requires a token-standard extension).

### F3 — LOW — Assets sent to a pool covenant outside its three vaults are unprotected

- **Affected:** any KCC20 UTXO owned by a `DexAmm` covenant other than vault A, vault B and the LP vault.
- **Root cause:** KCC20 releases every UTXO owned by the AMM whenever the AMM is an input. The modules constrain tokens A, B and LP only.
- **Reproduction:** CC3 (a stray token-C UTXO owned by the AMM is taken in an ordinary swap).
- **Impact:** funds sent to a pool covenant **by mistake** can be taken by anyone. Pool reserves are not affected: a stray A, B or LP UTXO owned by the AMM makes the operation fail instead (CC4, V2B).
- **Mitigation:** the front end must never send assets to a pool covenant. Document it for integrators.

### F4 — LOW — Exhaustion of the pre-minted LP supply blocks deposits — FIXED

- **Affected:** `DexDeposit` with a small `lp_total` (deployment parameter).
- **Root cause:** LP are pre-minted (the KCC20 standard has no restricted mint). A deposit needing more LP than the vault still holds is refused.
- **Reproduction:** LQ7. The long fuzzing campaign hit it 44 times with `lp_total = 10¹⁵` once the liquidity had grown by several orders of magnitude.
- **Impact:** the pool can no longer receive deposits (liveness). Funds are safe, and withdrawals still work.
- **Mitigation:** `lp_total ≥ 2⁶² − 1`. Since the share value `√(A·B)/L` never decreases (checked by INV1) and reserves are bounded by 2⁶² (128-bit arithmetic), `L ≤ √(A·B) < 2⁶²`, so the vault can never run out.
- **Fix applied:** `DexAmm.init` now requires `lp_total ≥ 2⁶² − 1` (constant `MIN_LP_TOTAL`). AC9 checks that a smaller supply is refused (and fails if the rule is removed). The test suite now uses `LP_TOTAL = 2⁶² − 1`, and the long fuzzing campaign never exhausts the LP vault.

### Second round — independent review

A second review was made from the code only, without the first-round conclusions. Every finding below is reproduced by an executable test in `tests/security_independent_review.rs`.

### R1 — CRITICAL — A rogue output in a module's genesis group drains the pool — FIXED

**Where:** `DexAmm.delegate`; the setup happens in `DexAmm.init`.

**Description.** `init` has no signature check, so anyone can submit it. It validates the designated output of each module genesis, but a KIP-20 genesis group may contain other outputs with **any** script. They all share the module's covenant id. `OpCovOutputCount` does not see genesis outputs, so `init` cannot count them. `delegate` then only checks that exactly one input carries one of the three module covenant ids. It does not check what that input runs.

**Attack.**
1. The attacker front-runs the deployer's `init` with an extra output in the `DexSwap` genesis group: a P2SH of `OP_TRUE`. The pool looks normal, and every module works.
2. Once liquidity is deposited, the attacker spends the AMM (`delegate`), the `OP_TRUE` UTXO ("the swap module": no module code runs), and the three vaults. The vaults release, because their owner covenant (the AMM) is an input. All reserves and the LP vault go to the attacker.

**Proof.**
- IR1A: `init` with the rogue output is accepted.
- IR1B: the drain was accepted before the fix.

**Fix (applied).** `delegate` receives the index of the module input and the three module template hashes, checked against `cfg.modules_hash`. It selects the template that matches the input's covenant id, reads the input state with `readInputStateWithTemplate`, and requires `amm_id ==` this AMM. A rogue UTXO, or genuine code under the wrong module id (IR1C), is then refused by `DexAmm`.

**Cost.** About 2 000 compute mass per DEX operation (NET1 re-run on the fixed sources).

### R2 — MEDIUM — A reserve pushed to ≥ 2⁶² freezes the pool — FIXED

**Where:** `DexDeposit`, `DexSwap` (and `DexWithdraw` for consistency).

**Description.** The 128-bit helpers require operands < 2⁶², but the new reserves are not bounded. A deposit (IR3) or a swap with a huge input can bring a reserve to ≥ 2⁶². Every later operation must multiply that reserve, so it fails. Withdrawals fail too (IR3B), and LP funds are frozen.

**Preconditions.** The attacker needs a token whose supply reaches 2⁶² − reserve, and gives those tokens to the pool, so the attack is expensive except for tokens with an enormous supply.

**Fix (applied).** `require(next_reserve_a < 2⁶²)` and `require(next_reserve_b < 2⁶²)` in the three modules.

### R3 — LOW — `init` accepts an unusable treasury — FIXED

`init` accepts a `treasury_scheme` other than 0x00–0x04 (IR6): KCC20 rejects such an owner scheme, so no swap could ever pay the treasury, and trading in the pool is impossible from the start. It also accepts a treasury owned by the AMM's own covenant id (IR6B), which mixes fees with the pool's vaults. The configuration is set by the deployer, so this is a deployment-safety issue.

**Fix (applied).** In `init`: `unsigned(cfg.treasury_scheme) <= 0x04` and `cfg.treasury_owner != myCovId`.

### Informational

| # | Observation |
|---|---|
| I1 | **Token templates must be whitelisted.** A pool listing a non-conserving KCC20 template is drained of its other reserve (TC2). Isolation holds: other pools are unaffected (CC1), and a malicious template cannot impersonate a whitelisted one (TC3) |
| I2 | **Contention.** One operation per pool UTXO, one wrap / unwrap per bank UTXO, one swap per borrowed treasury UTXO: about one per block each. A front-runner can make pending transactions fail at its own cost |
| I3 | **Genesis trust.** A genesis with several outputs on the same covenant id (duplicate AMM or modules), a token with several PublicMints (`TokenSeed`), or a wrong `config_hash` cannot be detected by the contracts. The deployment tooling and indexers must check them |
| I4 | **Transaction mass (measured, NET1).** With the consensus `MassCalculator` (Toccata rules), every DEX and WKAS transaction fits the block limits. The heaviest case, a swap with 10 inputs of a 9/10 token, uses 181 243 compute mass out of 500 000 (fixes included). Each output needs at least 0.2–1 KAS of dust to keep storage mass under the block limit, and 1–5 KAS to stay under the pre-Toccata standard cap of 100 000 |
| I5 | **Signature-script arguments are not signed**, so a relayer could alter them. KX1 shows that every economically meaningful mutation is refused, because the arguments are bound to the signed outputs. The only accepted mutation (another negative `treasury_in`) has no effect |
| I6 | **Immutable treasury.** The treasury owner cannot be changed. A lost key loses accumulated fees, never reserves. A multisig (P2SH) treasury is recommended |
| I7 | **No upgrade path.** A bug cannot be patched in place: a fixed version requires new pools. LPs can always exit (except `MIN_LIQUIDITY`) |
| I8 | **Redundant checks**, harmless: the treasury owner check in borrow mode, and `remaining == total` in the WKAS `init` (manual mutation analysis) |
| I10 | **Deployer-controlled genesis (characterized by IR2A).** An extra UTXO carrying the AMM's own covenant id (or the WKAS bank's) can only be created by the deployer in the genesis transaction, and it releases the vaults without the AMM running. No contract can detect it: users and indexers must check that the AMM and bank genesis groups have exactly one output. This makes I3 concrete: it is the main trust assumption of the protocol |
| I9 | **Wrapped Kaspa custody model.** The collateral is the bank covenant's own UTXO value: no custodian, bridge, operator, multisig or oracle. A deposit is the KAS added to the bank **in the same transaction** as the WKAS release, so no pending deposit can be replayed, and every redemption consumes the returned WKAS UTXOs. The remaining risks are the genesis checks (I3, F2) and the single-bank contention (I2) |

## 5. Invariants

| # | Invariant | How it is enforced | Verified by |
|---|---|---|---|
| 1 | Pool solvency: reserves never go below what the accounting allows | Pinned vault balances + exact formulas + `MIN_LIQUIDITY` | INV1, EC4, LQ5, LQ6 |
| 2 | A user cannot withdraw more than they own | LP must be returned (owner signature) and burnt proportionally | LQ4, LQ6, INV1 |
| 3 | Recorded reserves = actual vault balances | Exhaustive scan, `count == 1`, pinned balance, continuation | V2B, V3B, KX6, CC4, INV1 |
| 4 | Every swap pays the mandatory fees | `DexSwap`: LP fee in the invariant, treasury fee ≥ `ceil(0.3 % Δx)` in an output bound to the pool | T1B, T3B, FS2–FS10 |
| 5 | Fees reach only the treasury | Treasury owner and token committed in the configuration | T1C, T1D, FS5, AC1, AC2 |
| 6 | LP cannot be created or redeemed to extract value | Deposit / withdrawal formulas, `lp_supply` equality | 1B, 2B, LQ1–LQ3, EC1, EC3, INV1 |
| 7 | Cross-pool isolation | Vaults owned by distinct covenant ids, configuration commitment | CC1, CC2, TC2, TC3, L1B, L2B |
| 8 | No unauthorized privileged operation | No admin entrypoint; `init` bound to `config_hash` | KX7, AC0–AC8 |
| 9 | No economic value creation | `A·B` grows on every swap, share value never decreases, round trips lose | INV1, EC1, EC2, FS8 |
| 10 | WKAS collateral = circulating WKAS | `KAS_out − KAS_in == vault_in − vault_out` | W2B, W3B, W3C, CC6, INV2 |
| 11 | A KAS deposit backs WKAS only once | Collateral added in the same transaction, bank UTXO spent once | W2B, CC6, INV2 |
| 12 | Collateral cannot be redeemed twice | Returned WKAS UTXOs consumed, bank value decreases exactly | W3B, INV2 |
| 13 | LP accounting: `lp_supply = lp_total − lp_vault + MIN_LIQUIDITY`, and the LP vault never runs out | Equalities in the modules; `lp_total ≥ 2⁶² − 1` | INV1, AC9 |
| 14 | Covenant and vault dust cannot be skimmed | Output value ≥ input value | KX3, KX4, KX5 |

## 6. Tests created and executed

| File | Tests | Status |
|---|---|---|
| `tests/security_fee.rs` | 10 | 10 pass (FS2 failed before the F1 fix) |
| `tests/security_liquidity.rs` | 11 | 11 pass |
| `tests/security_cross_contract.rs` | 9 | 9 pass |
| `tests/security_kaspa.rs` | 7 | 7 pass |
| `tests/security_access.rs` | 10 | 10 pass |
| `tests/security_invariant.rs` | 2 | 2 pass |
| `tests/security_independent_review.rs` | 9 | 9 pass (IR1B, IR3, IR6, IR6B failed before the R1–R3 fixes) |
| `tests/security_network.rs` | 1 | 1 pass |
| Existing functional suites | 76 | 76 pass |

Harness additions in `tests/dex.rs`:
- a malicious token template;
- argument tampering, foreign signers, injected UTXOs, dust values;
- arbitrary sighash types;
- a helper that lists the inputs refusing a transaction.

After authorization, `DexSwap.sil` (F1) and `DexAmm.sil` (F4) were modified. The previous versions are kept in `tools/backup-pre-audit-fixes/` (local copy, not published). The full list is in `TESTS.md`.

**Fuzzing:**
- default runs: 970 VM transactions;
- long campaign (`DEX_FUZZ_ITERS=1000`): 4 433 (pool) + 2 000 (WKAS) VM transactions before the fixes, 4 224 + 2 000 after;
- second campaign (`DEX_FUZZ_ITERS=1500`, 7 seeds): 20 016 (pool) + 21 000 (WKAS) VM transactions;
- KX1: 132 argument mutations.

No invariant violation was found.

## 7. Fixes

| Finding | Status |
|---|---|
| F1 | **Fixed** in `DexSwap` (treasury output bound to the pool's vault output). Regression test: FS2 |
| F2 | Open: deployment procedure |
| F3 | Open: integration rule (never send assets to a pool covenant) |
| F4 | **Fixed** in `DexAmm.init` (`lp_total ≥ 2⁶² − 1`). Regression test: AC9 |
| R1 | **Fixed** in `DexAmm.delegate` (module template check). Regression tests: IR1B, IR1C |
| R2 | **Fixed** in the three modules (`next_reserve_* < 2⁶²`). Regression test: IR3 |
| R3 | **Fixed** in `DexAmm.init` (treasury scheme and owner). Regression tests: IR6, IR6B |

After the R1–R3 fixes, the contract comments were reduced to the essentials. The compiled bytecode of the five contracts was compared before and after this clean-up and is identical. The full suite was re-run: 135 / 135.

## 8. Residual risks

- **Unaudited by humans.** This audit and its tests cover the scenarios listed. Passing tests are not a proof of security.
- **Consensus-level validation**: mass and storage mass are measured (NET1), but standardness rules and mempool behaviour are not covered by the script-level harness.
- **Deployment correctness** (whitelisted templates, configuration, genesis structure, single PublicMint) rests on off-chain tooling.
- **Contention and front-running griefing** (I2).
- **Token standard assumptions**: the analysis relies on the behaviour of `DEX/kcc20.sil` and `DEX/mint.sil` as provided.

## 9. Deployment recommendations

0. ~~Apply the R1, R2 and R3 fixes.~~ Done, full suite re-run: 135 / 135.
1. ~~Apply the F1 fix.~~ Done, full suite re-run: 125 / 125.
2. ~~Enforce `lp_total ≥ 2⁶² − 1`.~~ Done, in `init` (F4).
3. ~~Measure transaction mass and storage mass (I4).~~ Done (NET1). Use at least 1 KAS of dust on vault outputs (5 KAS to stay under the pre-Toccata standard cap).
4. Build deployment tooling that creates the PublicMint and runs `init` back to back (F2), and checks single-output geneses and the full supply in one PublicMint (I3, I10).
5. Keep a whitelist of KCC20 templates. Pools with other templates must not be listed (I1).
6. Use a multisig treasury (I6), and never send assets to pool covenants (F3).
7. Plan for contention: several treasury UTXOs per token in borrow mode, and possibly several WKAS banks later (I2).
8. Run an independent human audit and a public testnet phase with a bug bounty before mainnet.
