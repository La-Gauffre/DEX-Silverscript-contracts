# DEX — VM test suite

**135 tests, 135 pass.** All audit findings with a contract fix are fixed: F1 and F4 (first round), R1 (CRITICAL), R2 and R3 (second round). Their proof-of-concept tests (FS2, AC9, IR1B, IR1C, IR3, IR6, IR6B) failed before the fixes, now pass, and stay as regression tests (see `SECURITY_AUDIT.md`).

**Where the tests run.** The crate `dex-vm-tests` is a member of the SilverScript workspace (it uses `silverscript-lang`, `silverscript-abi` and the rusty-kaspa script engine). It expects this layout: `DEX/contrats/*.sil`, `DEX/kcc20.sil`, `DEX/mint.sil`, `DEX/test/` and `KaspaRocket-Silverscript-Contract/kcc20.sil`. Another source directory can be given with `DEX_SRC_DIR`.

| Suite | Files | Tests |
|---|---|---|
| Functional A/B suites | `mint_burn_ab`, `swap_ab`, `treasury_ab`, `links_ab`, `init_ab`, `mixed_types_ab`, `wkas_ab` | 76 |
| Adversarial security suites | `security_access`, `security_cross_contract`, `security_fee`, `security_invariant`, `security_kaspa`, `security_liquidity` | 49 |
| Second review round | `security_independent_review`, `security_network` | 10 |

Version under test: **token A / token B** pools, one module per operation (`DexSwap`, `DexDeposit`, `DexWithdraw`), configuration committed in `config_hash` (treasury included), LP supply pre-minted into a vault, swap fees of 0.5 % for the LPs plus 0.3 % paid in tokens to the treasury, and the `WrappedKaspa` bank (WKAS).

## Principle

Every scenario is a **real transaction executed on the Kaspa VM** (`kaspa-txscript` with covenants enabled). **Every input is executed**, including:
- the token UTXOs (KCC20 leader, delegates, borrowed receive);
- the PublicMint;
- the covenant geneses, whose KIP-20 ids are recomputed by the VM.

| Variant | Transaction | Expected result |
|---|---|---|
| **A** (honest) | As a legitimate user would build it | **Every** input accepts it |
| **B** (attack) | Identical, except **one** parameter is falsified | Refused by the targeted contract **and by it alone**. Every other input, tokens included, accepts it, which proves that the intended rule is the one that blocks it |

Some security tests assert a refusal by **one of several** inputs (`failing_inputs`). In those cases, the test also checks which contracts accept the transaction.

The tests marked **characterization** document a behaviour that is accepted by design and analysed in the audit (for example, a malicious token draining its own pool).

## Running

```bash
# Whole suite
cargo test -p dex-vm-tests --release -- --test-threads=1

# One file
cargo test -p dex-vm-tests --release --test security_fee -- --test-threads=1 --nocapture

# Longer fuzzing campaign
DEX_FUZZ_ITERS=1000 cargo test -p dex-vm-tests --release --test security_invariant -- --nocapture
# Another seed
DEX_FUZZ_SEED=42 DEX_FUZZ_ITERS=500 cargo test -p dex-vm-tests --release --test security_invariant -- --nocapture

# Compile the contracts and print their size
DEX/test/tools/build.sh DexAmm DexSwap DexDeposit DexWithdraw WrappedKaspa

# Run the suite against other contract sources (e.g. a modified copy).
# DEX_SRC_DIR must contain kcc20.sil, mint.sil and contrats/, with
# ../KaspaRocket-Silverscript-Contract/kcc20.sil next to it.
DEX_SRC_DIR=/path/to/DEX cargo test -p dex-vm-tests --release --no-fail-fast

# Automated mutation testing (long)
python3 -I DEX/test/tools/mutation.py --jobs 2
```

## Parameters

| Parameter | Value |
|---|---|
| Tokens A, B, LP, WKAS | `DEX/kcc20.sil` (2 delegates / 3 outputs) unless stated otherwise; distinct covenant ids |
| Other token types | KaspaRocket `kcc20.sil` (9 / 10), a 20 / 20 variant, and a **malicious** variant without the conservation rule (security tests only) |
| `LP_TOTAL` (pre-minted LP supply) | 2⁶² − 1, the minimum accepted by `DexAmm.init` (F4 fix) |
| `MIN_LIQUIDITY` | 1 000 |
| `fee_bps` (LP fee) | 50 (0.5 % of the incoming token, kept in its reserve) |
| `treasury_bps` (treasury fee) | 30 (0.3 % of the incoming token, on top, paid to the treasury in that token) |
| Treasury | Test P2PK KCC20 owner (`[0x7E; 32]`), fixed in the configuration |
| Reference pool | After a first deposit of 10¹⁰ A + 10⁹ B |
| `WKAS_TOTAL` | 2.9·10¹⁸ (1 WKAS = 1 sompi) |

Expected amounts in the A variants are recomputed in Rust (`i128`) with the same formulas as the contracts.

---

# Functional A/B suites

## 1. Mint and burn of LP tokens (`tests/mint_burn_ab.rs`)

| # | Test | Variant | Scenario | Refused by |
|---|---|---|---|---|
| 1A | `t1a_first_mint_exact` | A | First deposit, `dl = isqrt(da·db) − MIN_LIQUIDITY` | — |
| 1B | `t1b_first_mint_one_too_many` | B | First deposit with **1 LP too many** | `DexDeposit` |
| 2A | `t2a_second_mint_proportional` | A | 10 % deposit, `dl = min(da·L/A, db·L/B)` | — |
| 2B | `t2b_second_mint_one_too_many` | B | Same deposit with **1 LP too many** | `DexDeposit` |
| 2C | `t2c_second_mint_supply_not_updated` | B | Same deposit, `lp_supply` not increased | `DexDeposit` |
| 2D | `t2d_one_sided_deposit` | B | Deposit of **A only** (`db = 0`) | `DexDeposit` |
| 3B | `t3b_mint_without_deposit_module` | B | LP taken out of the vault **without `DexDeposit`** | `DexAmm` |
| 4A | `t4a_burn_proportional` | A | 10⁸ LP burnt, `dl·A/L` A and `dl·B/L` B returned | — |
| 4B | `t4b_burn_one_a_too_many` | B | Same withdrawal with **1 A too many** | `DexWithdraw` |
| 4C | `t4c_burn_one_b_too_many` | B | Same withdrawal with **1 B too many** | `DexWithdraw` |
| 5A | `t5a_burn_down_to_min_liquidity` | A | Every circulating LP burnt: `MIN_LIQUIDITY` remains | — |
| 5B | `t5b_burn_below_min_liquidity` | B | **1 more LP**: below `MIN_LIQUIDITY` | `DexWithdraw` |
| 6B | `t6b_burn_without_withdraw_module` | B | Reserves taken **without `DexWithdraw`** | `DexAmm` |

## 2. Swap and vault attacks (`tests/swap_ab.rs`)

Every honest swap also pays the treasury fee (new UTXO, right after the vault of the incoming token; borrow successor right before it).

| # | Test | Variant | Scenario | Refused by |
|---|---|---|---|---|
| S1A | `s1a_a_to_b_exact` | A | 10⁹ A → `B − ceil(A·B / (A + x − LP fee))` B | — |
| S1B | `s1b_a_to_b_one_too_many` | B | Same swap with **1 B too many** | `DexSwap` |
| S1C | `s1c_a_to_b_without_lp_fee` | B | Swap at the **no-LP-fee price** | `DexSwap` |
| S1D | `s1d_lp_fee_stays_in_reserve` | A | LP fee stays in the reserve: `A·B` strictly grows | — |
| S2A | `s2a_b_to_a_exact` | A | 5·10⁷ B → A | — |
| S2B | `s2b_b_to_a_one_too_many` | B | Same swap with **1 A too many** | `DexSwap` |
| S3B | `s3b_take_both_sides` | B | Take **A and B** without bringing anything | `DexSwap` |
| S3C | `s3c_noop_swap` | B | **No-op swap** (would move the pool UTXO for free) | `DexSwap` |
| S3D | `s3d_swap_without_module` | B | Reserves changed **without `DexSwap`** | `DexAmm` |
| V1B | `v1b_swap_steals_lp_vault` | B | Honest swap that also empties the **LP vault** | `DexSwap` |
| V2B | `v2b_swap_with_second_vault` | B | **Second token-A UTXO owned by the AMM** in the tx | `DexSwap` |
| V3B | `v3b_swap_with_fake_vault` | B | **Copy of vault A** with a balance ≠ `reserve_a` | `DexSwap` |
| V4B | `v4b_swap_with_borrow_enabled_vault` | B | Vault A with **borrow enabled** | `DexSwap` |
| V5B | `v5b_swap_with_forged_config` | B | **Forged configuration** argument | `DexAmm` **and** `DexSwap` |

## 3. Treasury fee (`tests/treasury_ab.rs`)

0.3 % of the incoming token (rounded up), on top of the 0.5 % LP fee, paid to the treasury's KCC20 owner, either as **(a) a new UTXO** or **(b) by borrowed receive** into an existing treasury UTXO (borrow enabled, threshold 0, no signature).

| # | Test | Variant | Scenario | Refused by |
|---|---|---|---|---|
| T1A | `t1a_new_utxo_exact_fee` | A | A→B, exact fee in a new treasury UTXO | — |
| T1B | `t1b_new_utxo_fee_too_low` | B | **1 unit less** than the fee | `DexSwap` |
| T1C | `t1c_new_utxo_wrong_owner` | B | Fee paid to **another owner** | `DexSwap` |
| T1D | `t1d_new_utxo_wrong_token` | B | Fee paid in the **outgoing** token | `DexSwap` |
| T1E | `t1e_new_utxo_b_to_a` | A | B→A, fee in B | — |
| T1F | `t1f_overpay_accepted` | A | Paying **more** than the fee (tip) | — |
| T2A | `t2a_borrow_exact_fee` | A | A→B, exact fee by **borrow** of the treasury's A UTXO | — |
| T2B | `t2b_borrow_fee_too_low` | B | Borrow with **1 unit less** | `DexSwap` |
| T2C | `t2c_borrow_utxo_not_treasury` | B | Borrow of a borrow-enabled UTXO that is **not the treasury's** (KCC20 accepts, the DEX does not) | `DexSwap` |
| T2D | `t2d_borrow_b_to_a` | A | B→A by borrow of the treasury's B UTXO | — |
| T3A | `t3a_tiny_swap_pays_one_unit` | A | Swap of **one unit**: 1 unit to the treasury (rounded up) | — |
| T3B | `t3b_tiny_swap_zero_fee` | B | Swap of one unit **without** treasury fee | `DexSwap` |

## 4. AMM ↔ module links (`tests/links_ab.rs`)

| # | Test | Variant | Scenario | Refused by |
|---|---|---|---|---|
| L0A | `l0a_control_deposit` | A | Deposit with the right links (control) | — |
| L1B | `l1b_module_bound_to_other_amm` | B | `DexDeposit` **bound to another AMM** | `DexDeposit` |
| L2B | `l2b_amm_does_not_designate_module` | B | `DexDeposit` **not designated** by the AMM's configuration | `DexAmm` **and** `DexDeposit` |
| L3B | `l3b_amm_not_initialized` | B | Deposit on a **non-initialized AMM** | `DexAmm` **and** `DexDeposit` |
| L4B | `l4b_forged_config` | B | **Forged configuration** argument | `DexAmm` **and** `DexDeposit` |

## 5. Init (`tests/init_ab.rs`)

Real **KIP-20 geneses** of `DexSwap`, `DexDeposit` and `DexWithdraw`, and the LP PublicMint is actually executed.

| # | Test | Variant | Scenario | Refused by |
|---|---|---|---|---|
| I1A | `i1a_init_ok` | A | 3 modules created and linked, **whole LP supply** minted into the LP vault | — |
| I2B | `i2b_publicmint_not_emptied` | B | The PublicMint holds 2 × `LP_TOTAL`: LP would remain mintable | `DexAmm` |
| I3B | `i3b_lp_vault_not_owned_by_amm` | B | LP supply minted **to a third party** | `DexAmm` |
| I4B | `i4b_module_bound_to_other_amm` | B | `DexDeposit` created **for another AMM** | `DexAmm` |
| I5B | `i5b_wrong_recorded_module_id` | B | The new `config_hash` commits a **wrong** `DexDeposit` id | `DexAmm` |
| I6B | `i6b_init_twice` | B | **Second init** | `DexAmm` |
| I7B | `i7b_same_token_twice` | B | Pool **A / A** | `DexAmm` |
| I8B | `i8b_lp_equals_a` | B | **LP token = token A** | `DexAmm` |

## 6. Mixed token types (`tests/mixed_types_ab.rs`)

| Type | Delegates / outputs | Source |
|---|---|---|
| Std | 2 / 3 | `DEX/kcc20.sil` |
| Kr | 9 / 10 | `KaspaRocket-Silverscript-Contract/kcc20.sil` |
| Big | 20 / 20 | Test variant of `DEX/kcc20.sil` (more permissive than the DEX) |

| # | Test | Variant | Scenario | Refused by |
|---|---|---|---|---|
| M1A | `m1a_std_to_kr_swap` | A | Swap A (Std) → B (Kr) | — |
| M1B | `m1b_std_to_kr_one_too_many` | B | Same swap with **1 B too many** | `DexSwap` |
| M2A | `m2a_kr_to_std_with_ten_inputs` | A | Swap B (Kr) → A with **10 B inputs** | — |
| M3A | `m3a_deposit_on_mixed_pool` | A | Deposit on a Std + Kr pool | — |
| M4A | `m4a_withdraw_on_mixed_pool` | A | Withdrawal on a Std + Kr pool | — |
| M5B | `m5b_config_type_mismatch` | B | Config says B is Std, the B UTXOs are Kr | `DexSwap` |
| M6A | `m6a_kr_to_big_swap` | A | Swap A (Kr, 3 UTXOs) → B (Big) | — |
| M7A | `m7a_big_token_ten_inputs` | A | Big token, **10 B inputs** | — |
| M7B | `m7b_big_token_eleven_inputs` | B | Big token, **11 B inputs**: the token accepts, the DEX refuses (`MAX_KCC20_SCAN = 10`) | `DexSwap` |

## 7. Wrapped Kaspa (`tests/wkas_ab.rs`)

| # | Test | Variant | Scenario | Refused by |
|---|---|---|---|---|
| W1A | `w1a_init` | A | Whole WKAS supply minted into the bank's vault, PublicMint emptied | — |
| W1B | `w1b_init_publicmint_not_emptied` | B | WKAS would remain mintable after init | `WrappedKaspa` |
| W1C | `w1c_init_twice` | B | **Second init** | `WrappedKaspa` |
| W2A | `w2a_wrap` | A | Wrap: 5 KAS added to the bank, 5·10⁸ WKAS received | — |
| W2B | `w2b_wrap_one_too_many` | B | **1 WKAS more** than the KAS deposited | `WrappedKaspa` |
| W2C | `w2c_wrap_first_ever` | A | First wrap on a freshly initialized bank | — |
| W3A | `w3a_unwrap` | A | Unwrap: 5·10⁸ WKAS back to the vault, 5 KAS returned | — |
| W3B | `w3b_unwrap_one_sompi_too_many` | B | **1 sompi more** than the WKAS returned | `WrappedKaspa` |
| W3C | `w3c_unwrap_everything` | A | Unwrap of **all** circulating WKAS: the bank is back to its dust | — |
| W4B | `w4b_noop_exchange` | B | Exchange that changes nothing (anti-griefing) | `WrappedKaspa` |
| W5B | `w5b_steal_vault_without_bank` | B | Empty the WKAS vault **without the bank** | the token (vault) |
| W6B | `w6b_fake_vault` | B | Vault copy with a balance ≠ `vault_balance` | `WrappedKaspa` |
| W7B | `w7b_vault_borrow_enabled` | B | Vault with **borrow enabled** | `WrappedKaspa` |
| W8B | `w8b_second_vault` | B | Second WKAS UTXO owned by the bank | `WrappedKaspa` |
| W8C | `w8c_second_vault_exact_copy` | B | **Exact-balance copy** next to the real vault | `WrappedKaspa` |

---

# Adversarial security suites

## 8. Fee security (`tests/security_fee.rs`)

| # | Test | Scenario | Expected | Result |
|---|---|---|---|---|
| FS1 | `fs1_two_pools_separate_treasury_outputs_accepted` | Control: two pools in one tx, the same incoming token, each paying its own treasury output | Accepted | ✅ |
| FS2 | `fs2_vuln_f1_two_pools_share_one_treasury_output` | **F1**: both pools reference **one** treasury output holding max(fee₁, fee₂) | Refused | ✅ (failed before the F1 fix: 3 000 000 paid instead of 4 500 000) |
| FS3 | `fs3_fee_computed_on_a_smaller_base` | Fee computed on half of `Δx` | Refused by `DexSwap` | ✅ |
| FS4 | `fs4_treasury_out_points_to_the_vault` | `treasury_out` = the vault continuation | Refused by `DexSwap` | ✅ |
| FS5 | `fs5_treasury_out_points_to_the_trader_output` | `treasury_out` = the trader's own output | Refused by `DexSwap` | ✅ |
| FS6 | `fs6_borrow_mode_points_to_the_vault_input` | Borrow mode, `treasury_in` = the vault input | Refused by `DexSwap` | ✅ |
| FS7 | `fs7_borrow_presented_as_new_utxo` | Borrowed treasury UTXO declared as a new UTXO | Refused by `DexSwap` | ✅ |
| FS8 | `fs8_splitting_never_lowers_the_fee` | 5 sequential swaps of Δ/5 vs one swap of Δ (all on the VM) | Split total ≥ single fee | ✅ |
| FS9 | `fs9_dust_swaps_always_pay` | Swaps of 1, 2, 3, 33, 50 units with a zero treasury fee | Each refused | ✅ |
| FS10 | `fs10_lp_fee_cannot_be_skipped_with_treasury_overpayment` | No-LP-fee output while overpaying the treasury ×10 | Refused by `DexSwap` | ✅ |

## 9. Pool, liquidity and economic security (`tests/security_liquidity.rs`)

| # | Test | Scenario | Expected | Result |
|---|---|---|---|---|
| LQ1 | `lq1_withdraw_with_lp_supply_too_high` | Withdrawal with `lp_supply′ + 1` | Refused by `DexWithdraw` | ✅ |
| LQ2 | `lq2_withdraw_with_lp_supply_too_low` | Withdrawal with `lp_supply′ − 1` | Refused by `DexWithdraw` | ✅ |
| LQ3 | `lq3_deposit_with_lp_supply_too_low` | Deposit with `lp_supply′ − 1` | Refused by `DexDeposit` | ✅ |
| LQ4 | `lq4_withdraw_someone_elses_lp` | Burning a victim's LP with the attacker's signature | Refused by the LP token | ✅ |
| LQ5 | `lq5_withdraw_before_any_deposit` | Withdrawal from a pool that never received liquidity | Refused by `DexWithdraw` | ✅ |
| LQ6 | `lq6_withdraw_more_reserves_than_the_lp_are_worth` | 1 A and 1 B more than the burnt LP are worth | Refused by `DexWithdraw` | ✅ |
| LQ7 | `lq7_f4_lp_vault_exhaustion_blocks_deposits` | **F4**: deposit needing more LP than the vault holds (state forced artificially; unreachable since the F4 fix); capped deposit | Refused; capped accepted | ✅ |
| EC1 | `ec1_deposit_then_withdraw_never_profits` | Unbalanced deposit + immediate withdrawal, 4 ratios | Never more than deposited, per token | ✅ |
| EC2 | `ec2_swap_round_trip_always_loses` | A → B → A, 3 sizes | Always less A than spent | ✅ |
| EC3 | `ec3_first_depositor_inflation_attack_is_unprofitable` | Tiny first deposit, 1-LP donation, victim deposit, attacker exit (all on the VM) | Attacker loses money | ✅ |
| EC4 | `ec4_withdrawals_cannot_touch_min_liquidity` | All circulating LP burnt; then draining both reserves | Reserves stay > 0; drain refused | ✅ |

## 10. Cross-contract and token compatibility (`tests/security_cross_contract.rs`)

| # | Test | Scenario | Expected | Result |
|---|---|---|---|---|
| CC1 | `cc1_cannot_take_another_pools_vault` | Pool 2's vault taken inside a pool 1 swap | Refused by pool 2's vault | ✅ |
| CC2 | `cc2_cannot_take_another_pools_lp_vault` | Another pool's LP vault taken inside a swap | Refused | ✅ |
| CC3 | `cc3_f3_stray_token_owned_by_the_amm_is_claimable` | **F3**: a stray token-C UTXO owned by the AMM is claimed in a swap | Accepted (reserves untouched) | ✅ (characterization) |
| CC4 | `cc4_stray_pool_token_owned_by_the_amm_blocks_but_cannot_be_stolen` | Stray token-A UTXO owned by the AMM in a swap | Refused by `DexSwap` | ✅ |
| TC1 | `tc1_honest_token_cannot_be_inflated` | Standard token: B created from nothing | Refused by the token | ✅ |
| TC2 | `tc2_malicious_token_drains_only_its_own_pool` | Pool (A, **malicious token**): A drained with 1 real unit | Accepted: only that pool (whitelisting required) | ✅ (characterization) |
| TC3 | `tc3_token_type_must_match_the_committed_template` | Malicious UTXOs presented as the pool's token B | Refused by `DexSwap` | ✅ |
| CC5 | `cc5_wrap_and_swap_in_one_transaction` | KAS → WKAS (wrap) → B (swap) in **one** transaction | Accepted | ✅ |
| CC6 | `cc6_wrap_and_swap_with_missing_collateral` | Same, 1 sompi of collateral missing | Refused by `WrappedKaspa` | ✅ |

## 11. Kaspa / SilverScript execution (`tests/security_kaspa.rs`)

| # | Test | Scenario | Expected | Result |
|---|---|---|---|---|
| KX1 | `kx1_sigscript_argument_mutation_fuzz` | **132** transactions: every integer argument of `DexSwap.swap` mutated by ±1, ±2, ±1000, in both treasury modes | Every mutation refused, except a negative `treasury_in` in new-UTXO mode (no effect) | ✅ |
| KX2 | `kx2_trader_tokens_signed_by_someone_else` | A victim's token UTXO spent with another key | Refused by the token | ✅ |
| KX3 | `kx3_amm_dust_cannot_be_skimmed` | AMM continuation with 1 sompi less | Refused by `DexAmm` | ✅ |
| KX4 | `kx4_module_dust_cannot_be_skimmed` | `DexSwap` continuation with 1 sompi less | Refused by `DexSwap` | ✅ |
| KX5 | `kx5_vault_dust_cannot_be_skimmed` | Vault continuation with 1 sompi less | Refused by `DexSwap` | ✅ |
| KX6 | `kx6_stale_pool_state` | Swap built on a stale pool state | Refused by `DexSwap` | ✅ |
| KX7 | `kx7_only_intended_entrypoints_exist` | Public entrypoints of every artifact | Exactly the intended ones, no privileged function | ✅ |

## 12. Access control (`tests/security_access.rs`)

| # | Test | Scenario | Expected | Result |
|---|---|---|---|---|
| AC0 | `ac0_honest_init` | Honest `DexAmm.init` (control) | Accepted | ✅ |
| AC1 | `ac1_init_with_attacker_treasury_argument` | `init` with the attacker's treasury as argument | Refused by `DexAmm` | ✅ |
| AC2 | `ac2_init_rewrites_the_treasury` | `init` that rewrites the treasury in the new configuration | Refused by `DexAmm` | ✅ |
| AC3 | `ac3_init_with_swapped_module_templates` | Module templates in the wrong order | Refused by `DexAmm` | ✅ |
| AC4 | `ac4_lp_token_equal_to_token_b` | Pool whose LP token is token B | Refused by `DexAmm` | ✅ |
| AC5 | `ac5_modules_cannot_be_spent_without_their_amm` | `DexSwap`, `DexDeposit`, `DexWithdraw` spent alone | Each refused | ✅ |
| AC6 | `ac6_wkas_init_into_attacker_vault` | WKAS supply minted to the attacker (and honest init as control) | Refused by `WrappedKaspa` | ✅ |
| AC7 | `ac7_wkas_exchange_before_init` | Exchange on a non-initialized bank | Refused by `WrappedKaspa` | ✅ |
| AC8 | `ac8_f2_public_split_before_init_blocks_the_pool` | **F2**: anyone splits the LP PublicMint before `init`; `init` then fails | Split accepted, init refused | ✅ (characterization) |
| AC9 | `ac9_f4_init_refuses_a_small_lp_supply` | **F4 fix**: `init` with `lp_total = 10¹⁵ < 2⁶² − 1` | Refused by `DexAmm` | ✅ |

## 13. Invariant fuzzing (`tests/security_invariant.rs`)

Stateful, seeded, reproducible random sequences on the VM. At every step the honest transaction must be accepted and the **+1 extraction** variant refused, then the invariants are checked.

| # | Test | Operations | Invariants checked at every step |
|---|---|---|---|
| INV1 | `inv1_pool_random_sequences` | Random swaps A→B / B→A, deposits and withdrawals by several users (reserves kept below 2⁶¹, inside the 2⁶² arithmetic bound; the LP vault must never run out) | Reserves > 0 (solvency); `lp_supply = LP_TOTAL − lp_vault + MIN_LIQUIDITY`; Σ holders = `lp_supply − MIN_LIQUIDITY` (ownership); no negative holding; `A·B` strictly grows on every swap; share value `√(A·B)/L` never decreases; every +1 extraction refused |
| INV2 | `inv2_wkas_random_sequences` | Random wraps / unwraps by several users | Σ holders = circulating WKAS; vault within bounds; bank value = dust + circulating (exact x in / out); every −1 sompi variant refused |

**Executions recorded:**

| Run | INV1 (pool) | INV2 (WKAS) |
|---|---|---|
| Default (150 steps, seeds 1, 2 / 7) | ~300 steps, ~670 VM transactions | 150 steps, 300 VM transactions |
| `DEX_FUZZ_ITERS=1000`, before the fixes (`lp_total = 10¹⁵`) | 1 956 executed steps + 44 deposits refused for LP-vault exhaustion (**F4 found**), 4 433 VM transactions | 1 000 steps, 2 000 VM transactions |
| `DEX_FUZZ_ITERS=1500`, seeds 3, 4, 5, 6, 11, 12, 13 (campaign, `tools/results/fuzz_campaign.txt`) | 8 700 executed steps, 1 800 skipped by the 2⁶¹ test bound, **20 016 VM transactions**, all invariants held | 10 500 steps, **21 000 VM transactions**, all invariants held |
| `DEX_FUZZ_ITERS=1000`, seed 21, after the R1–R3 fixes | 999 executed steps, 2 253 VM transactions, all invariants held | 1 000 steps, 2 000 VM transactions, all invariants held |
| `DEX_FUZZ_ITERS=1000`, after the fixes | 1 878 executed steps (482 A→B, 448 B→A, 480 deposits, 468 withdrawals), 122 skipped by the 2⁶¹ test bound, **4 224 VM transactions**, all invariants held, LP vault never exhausted | 1 000 steps, **2 000 VM transactions**, all invariants held |

## 14. Independent review findings (`tests/security_independent_review.rs`)

Findings of a second, independent code review, reproduced as executable proofs of concept. Tests named `…_must_be_refused` assert the secure behaviour: they failed before the R1–R3 fixes and pass now. Tests named `…_characterization` document behaviour that no contract can prevent.

| # | Test | Scenario | Before the fixes | After the fixes |
|---|---|---|---|---|
| IR0 | `ir0_honest_init_control` | Honest `init` (control) | pass | pass |
| IR1A | `ir1a_init_accepts_a_rogue_output_in_a_module_genesis_group_characterization` | Anyone submits `init` with an extra `OP_TRUE` output in the `DexSwap` genesis group: it shares `DexSwap`'s covenant id. `init` accepts it (genesis outputs are invisible to `OpCovOutputCount`) | pass (accepted) | pass (accepted; harmless with the fix) |
| IR1B | `ir1b_critical_rogue_module_drain_must_be_refused` | **CRITICAL.** The rogue UTXO is spent as "the swap module" next to the AMM (`delegate`): the three vaults are sent to the attacker | **FAIL: drain accepted** | pass (refused by `DexAmm`) |
| IR1C | `ir1c_genuine_module_code_under_the_wrong_module_id_must_be_refused` | Genuine `DexDeposit` code carrying the swap module id | pass (refused by `DexDeposit`) | pass (refused by `DexAmm` and `DexDeposit`) |
| IR2A | `ir2a_rogue_amm_id_utxo_drains_vaults_characterization` | A UTXO carrying the AMM's covenant id (only the deployer can create it at genesis) releases a vault without the AMM running | pass (accepted: deployer trust) | pass (same) |
| IR3 | `ir3_deposit_pushing_a_reserve_to_2_62_must_be_refused` | **MEDIUM.** A deposit that brings a reserve to ≥ 2⁶² | **FAIL: accepted** | pass (refused by `DexDeposit`) |
| IR3B | `ir3b_frozen_pool_after_a_2_62_reserve_characterization` | With a reserve ≥ 2⁶², an honest withdrawal can no longer be validated (frozen funds) | pass | pass |
| IR6 | `ir6_init_with_invalid_treasury_scheme_must_be_refused` | `init` with `treasury_scheme = 0x05` (no swap could ever pay the treasury) | **FAIL: accepted** | pass (refused by `DexAmm`) |
| IR6B | `ir6b_init_with_the_amm_as_treasury_must_be_refused` | `init` whose treasury owner is the AMM's own covenant id | **FAIL: accepted** | pass (refused by `DexAmm`) |

## 15. Network limits (`tests/security_network.rs`)

| # | Test | Checks |
|---|---|---|
| NET1 | `net1_dex_transactions_fit_network_limits` | Script units of every input measured on the VM, compute budgets derived, then compute, transient and storage mass computed with the consensus `MassCalculator` (mainnet parameters, Toccata rules) for: swap (treasury as new UTXO, borrowed treasury, 10 inputs of a 9/10 token), deposit, withdrawal, WKAS wrap and unwrap. Every transaction fits the block limits (compute 500 000, transient 1 000 000, storage 500 000) with an adequate output dust |

Results (current contracts, R1–R3 fixes included):

| Operation | Compute mass | Transient mass | Min dust for storage ≤ 500 000 | Min dust for storage ≤ 100 000 |
|---|---|---|---|---|
| swap, treasury new UTXO | 46 301 | 143 924 | 0.5 KAS | 5 KAS |
| swap, borrowed treasury | 51 394 | 160 296 | 0.5 KAS | 5 KAS |
| swap, 10 inputs of a 9/10 token | 181 243 | 574 092 | 0.5 KAS | 2 KAS |
| deposit | 60 058 | 191 752 | 0.5 KAS | 5 KAS |
| withdrawal | 55 285 | 174 380 | 1 KAS | 5 KAS |
| WKAS wrap | 16 102 | 51 568 | 0.5 KAS | 2 KAS |
| WKAS unwrap | 20 546 | 67 504 | 0.2 KAS | 1 KAS |

## Automated mutation testing

`tools/mutation.py` mutates every `require` of the five contracts (deletion, comparison flip, off-by-one) on a copy, and runs the test suites against each mutant. A campaign on the contracts before the R1–R3 fixes was still running when this file was last updated. Its report is written to `tools/results/mutation_report.md`, and surviving mutants will be analysed in a later round.

## Manual mutation checks

One check is removed from a contract, and at least one test must then fail. Results from earlier rounds:

| Contract | Removed check | Caught by |
|---|---|---|
| `DexSwap` | `paid >= fee` | T1B, T2B, T3B |
| `DexSwap` | `OpOutputCovenantId(t_out) == token` | T1D |
| `DexSwap` | `a_in != b_in` | S3C |
| `DexSwap` | no LP input | V1B |
| `DexSwap` | `t.owner == t_owner` (borrow) | none: **redundant** (successor validated with the treasury owner) |
| `WrappedKaspa` | `KAS_out − KAS_in == vault_in − vault_out` | W2B, W3B |
| `WrappedKaspa` | `count == 1` | W8C |
| `WrappedKaspa` | `v.amount == vault_balance` | W6B |
| `WrappedKaspa` | borrow disabled | W7B |
| `WrappedKaspa` | no-op refused | W4B |
| `WrappedKaspa` | `!initialized` | W1C |
| `WrappedKaspa` | `pm.remaining == total` | none: **redundant** (implied by "minted = total, remaining ends at 0") |
| `DexSwap` | F1 fix: `t_out == vault_out ± 1` | FS2 |
| `DexAmm` | F4 fix: `lp_total ≥ 2⁶² − 1` | AC9 |

## Files

| File | Role |
|---|---|
| `Cargo.toml` | Crate `dex-vm-tests`, member of the root workspace |
| `tests/dex.rs` | Harness: compilation, arbitrary states, `Config` and its hash, multi-token transactions (borrowed receive included), swap / deposit / withdraw builders, attack options (argument tampering, foreign signer, injected UTXOs, dust values), KIP-20 genesis ids, signatures with any sighash type, assertions |
| `tests/*_ab.rs` | Functional A/B suites (76 tests) |
| `tests/security_*.rs` | Adversarial security suites (59 tests) |
| `SECURITY_AUDIT.md` | Audit report: threat model, findings, fixes, residual risks |
| `tools/build.sh`, `tools/ctor.py` | Compile the contracts with dummy constructor arguments and print their size |
| `tools/backup-v2-fees/` | Copy of an earlier contract version (with `DexGovernance`); local only, not published |
| `tools/backup-pre-audit-fixes/` | Contracts before the F1 / F4 fixes (to reproduce FS2 failing); local only, not published |
| `tools/results/proposed_fixes.diff` | Diff of the R1–R3 fixes (before the comment clean-up) |
| `tools/mutation.py` | Automated mutation testing |
| `tools/results/` | Campaign outputs: fuzzing campaign, last full-suite run (`full_suite.txt`), diff of the R1–R3 fixes |

## History

- **v1 (KAS / token)**: 32 tests. They found a bug in `init` (`OpCovOutputCount` does not see genesis outputs), which was fixed.
- **v2 (token / token)**: 37 tests.
- **v2 + fees**: LP fee 0.5 %, 5 KAS protocol fee, `DexGovernance` and `syncFees`. 50 tests.
- **+ mixed token types**: 59 tests.
- **+ R1 / R2 fixes**: 65 tests.
- **Treasury fee in tokens**: governance removed, `DexSwap` module. 61 tests.
- **+ Wrapped Kaspa**: 76 tests.
- **+ adversarial security suites**: 124 tests, 1 failing on purpose (F1 proof of concept).
- **+ audit fixes F1 and F4**: treasury output bound to the pool's vault output; `lp_total ≥ 2⁶² − 1`. 125 tests, all pass.
- **+ second review round**: independent review proofs of concept and network limits. 135 tests, 131 pass before the R1–R3 fixes (4 proofs of concept failing).
- **+ R1–R3 fixes** (current): module template check in `delegate`, reserves < 2⁶² in every module, treasury checks in `init`; contract comments reduced (compiled bytecode unchanged). 135 tests, all pass.
