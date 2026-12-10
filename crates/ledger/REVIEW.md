# haystash-ledger: independent review (10 December 2026)

Scope: `crates/ledger` at `97d7b05`, read against decisions D6, D7, D10, design 02 §2–§9,
`NOTES.md`, and how `crates/coordinator` calls the ledger (`tick.rs`: metering, `run_round`,
`settle`, `apply_settlement`; `coordinator.rs`: replay and proofs). Every fix below has a test
in `tests/review.rs` that fails on the code as it was. No public signature changed; one public
struct (`RecountResult`) gained a field, which nothing outside the crate builds by hand.

## Fixed

| # | Severity | Problem | Fix |
|---|---|---|---|
| 1 | High | `verify_integrity` only checked that payouts add up to what platforms pay, plus the root and commitment. A report could give one platform a negative net due and another a larger one; `apply_settlement` then booked the negative amount as **new credits** for the first platform, paid for by the second. It could also pay a coordinator out of the treasury line, add operator lines with no work, or pay a platform as an operator, and still pass. | `verify_integrity` now recomputes every line from the report's own numbers: no negative amounts; gross = base + overages = sum of its spaces; net due = gross − offset; offset, surplus and forfeit follow the cap exactly; work lines follow tier prices and pro-rata scaling; operator lines equal their work; coordination lines recomputed exactly; auditors within their part; pools from the split; treasury and reserve lines match totals; one line per payee and kind, in order, and payee and kind must belong together. `apply_settlement` relies on it. Tests: `forged_negative_net_due_is_refused`, `forged_coordination_line_is_refused`. |
| 2 | High | The recount compared only some fields (platform gross and net, space totals, payout lines). A coordinator could change anything else and reseal the report, and `exact()` still said true: the epoch's dates (which drive `last_use`, credit lapse and the 12-month Customer House window), work lines, per-space usage, light-node netting. `within(1%)` also passed with different parameters, prices or epoch, because those count as "0% deviation". | The recount now compares the commitment (which hashes the whole report) and the epoch, and `within` also requires the same epoch, parameters and prices (`RecountResult.terms_match`). Test: `recount_sees_every_field_and_the_epoch`. |
| 3 | Medium | Coordinator and auditor shares divided by a u128 total cast to u64. Above u64 the cast cut the total short, so each share came out too large: two coordinators were paid 4/3 of their pool, taken from the treasury. Needs absurd but representable inputs (for example two platforms each filing u64::MAX micro space-months at a low price, or audit counts near u64::MAX). | Totals above u64 are refused. Test: `huge_space_months_or_audits_never_overpay`. |
| 4 | Medium | The market failed on large inputs that are only someone's own word: capacity in asks (accepted in full below the price, so the sum overflowed u64), a bid's demand (the 70% target overflowed), or a high last price in posted mode. A failed round makes the coordinator fall back to the floor, so any one operator or coordinator could pin the price to the floor. `accepted_total` (used by the coordinator) also summed with plain `+` and would panic or wrap. `clamp_price` (public) panicked on a move limit above 100%. | Demand, target, accepted totals and the posted-mode step saturate instead of failing; `clamp_price` treats a limit above 100% as 100% and an upper edge too large to hold as no limit. Test: `market_survives_huge_capacity_demand_and_prices`. |
| 5 | Medium | The posted-to-auction switch counted any group with capacity above zero. Three operators at a third each plus two token asks of one micro-unit made "5 groups, none above a third", so the auction ran in a market of three. | A group counts towards the minimum only if it offers at least half an equal share, `1/(2 × min)` of staked capacity (10% with the placeholder 5). All groups still count in the one-third test. Test: `token_groups_do_not_switch_to_the_auction`. |
| 6 | Medium | A penalty too large to hold (for example a huge count of failed audits, or a large misreported amount) made `assess` return an overflow error, so the penalty could not be applied at all and the offender kept its bond. An offender could also name itself as reporter (getting 10% of its own cut back), as repairer, or as an SLA claimant. | Penalty amounts saturate, then the cut is limited by the bond as before. Shares naming the offender itself are forfeited instead. A negative misreported amount is refused. Test: `penalties_cannot_be_dodged`. |
| 7 | Low | Overdue days counted from the first debt in the list, not the oldest. Booking settlements with times out of order (allowed) let an old debt hide behind a newer one: 40 days overdue showed as "grace". | Overdue counts from the oldest unpaid amount, and debts are kept oldest first so payments clear the oldest. Test: `overdue_counts_from_the_oldest_debt`. |
| 8 | Low | A light node of platform B could name a space of platform A as its site; the earnings then showed on A's per-space CSV as a rebate A never received. | A space's line shows only earnings of light nodes of its own platform. Test: `light_node_rebate_only_on_its_own_platforms_space`. |
| 9 | Low | An audit record naming a platform as auditor settled fine but could never be booked, which stuck the epoch. | Refused at settlement. Test: `platform_auditor_is_refused_at_settlement`. |
| 10 | Low | `apply_settlement` required an account for every platform line, even one with nothing to book (light-node work under an unknown platform id, all forfeited). One mis-registered light node stopped the whole epoch. | An account is required only when something is booked for the platform. Test: `unknown_light_node_platform_does_not_block_the_epoch`. |
| 11 | Low | Read-only totals (`credits`, `net_paid`, `fees_by_platform`, `owed_by_party`, `debt`, the gate's total, `saturating_sub_floor0`) used plain `+` or negation and could panic on extreme balances; `standing` and `apply_settlement` call `credits`. | Saturating sums. Booked amounts still use checked arithmetic. Test: `credit_total_does_not_overflow`. |
| 12 | Low | Credit parameters were never validated: a discount cap above 100% was accepted and the next purchase panicked; the standing steps (writes stop, read-only, deletion protection) could be set out of order. | `Params::validate` now checks credit parameters. Test: `credit_params_are_validated`. |
| 13 | Low | The same report twice on one invoice billed the epoch twice. | `build_invoice` refuses a repeated epoch. Test: `invoice_refuses_the_same_epoch_twice`. |
| 14 | Low | An allowance too large to hold made the space charge fail instead of covering all usage. | The allowance saturates. Test: `huge_allowance_saturates`. |

Checked and found sound: the Merkle commitment (leaves and nodes domain-separated, odd node
carried up rather than duplicated, empty set has its own root, epoch and a length-prefixed
payee in every leaf, so a proof cannot be moved to another line, party or epoch); money never
created or lost in `settle` (shares round down, the remainder goes to the treasury; property
tests cover it); the same epoch cannot be booked twice; iteration is over sorted maps
everywhere an amount, remainder or hash depends on it; the price-list notice, quarterly
interval and one-year lock edges; refunds limited to unused, refundable, in-window credits
and refused while in debt.

## Not fixed (need a decision or a signature change)

| # | Severity | Problem | What a fix needs |
|---|---|---|---|
| A | Medium | **One report per epoch for the whole ledger.** `apply_settlement` refuses any second report with the same epoch id. With several coordinators (Phase 3, D4 "one commitment per cell and per coordinator per epoch") the second coordinator's report is refused. | Key settled epochs by (coordinator, epoch). Reports carry no single coordinator today, so this needs a new field and a new booking function. |
| B | Medium | **Work is trusted as filed.** Records for the same holder are added together, so a duplicated record pays twice; work above what spaces used, work for pieces a node does not hold, and work for nodes that failed their audits all pay. The ledger has no way to know. Inflated work only moves money between operators (they are capped by the pool) or from the treasury, but it is real money. `check_metering` and the recount list the mismatch without judging it. | Refuse work above usage per region and tier inside `settle` (the coordinator already files them equal). Not done because the private settlement crate's tests file work independently of usage. Failed-audit exclusions need an input listing failed nodes per epoch. |
| C | Medium | **Which platform owns a space is the coordinator's word.** A coordinator can bill a space to another platform. The ledger keeps no record of ownership. | A registry of space → platform, signed by the platform when the space is created, checked when reports are booked. |
| D | Medium | **Unbonding can be requested early and kept.** A party can ask to withdraw its whole bond on day one, keep operating, and after 28 days withdraw at any moment, for example right after cheating. The design's reason for unbonding ("cannot unstake before being caught") is lost. | Requested amounts should stop counting towards the required bond (the party must top up or stop serving), or a request should lapse if not completed within a short window. |
| E | Medium | **Independence rests on `GroupId`, which the ledger takes as given.** The mode switch, the spread rule and the light-node cap all assume one operator cannot appear as several groups. In the coordinator a node's group comes from registration. The ledger cannot check identity. | Groups must be assigned by identity checks (D6 says staked operators are identity-checked), never chosen by the operator. Same for the gate's "40% per platform": it counts platform ids, not ownership groups. |
| F | Low | **Quality score is an input in the ask.** If the ask is the operator's own signed message, it can raise its own score. The coordinator currently sets every score to 100%. | The caller must fill `Ask.quality` from `quality::score` on measured audits and uptime, never from the operator. A never-audited newcomer scores a neutral 50%, so an operator with a worse record can reset to 50% under a new identity (again E). |
| G | Low | `PriceAgreement` fields are public and `PriceBook::add_agreement` does not check the discount cap or the one-year length. `PriceAgreement::lock` trusts `at` as the signing time; a future `at` captures an announced list for a year that has not started. | Check cap and length in `add_agreement` (needs the credit params, so a new function). Pass the real time from the caller. |
| H | Low | When governance moves the floor or ceiling by more than 10%, the ±10% clamp (applied second, per §7.1 step 4) wins and the price stays outside the band for some weeks. | Decide which wins. The spec's order is kept. |

## Economic questions for the owner

1. **Uniform price lets the marginal ask set everyone's price.** In auction mode one operator
   with several asks (or friends) can offer its last units high and be paid that price on all
   its cheap units. Floor, ceiling, the ±10% limit and posted mode until the market is deep
   are the only brakes. Do you accept this, or want a pay-as-bid or capped-margin rule?
2. **Withheld capacity.** In both modes an operator can simply offer less to push the price
   up 10% a week. Posted mode moves on utilisation, which withholding raises. Should
   Haystash's own anchors commit to always offering capacity at the posted price (design 02
   §9 says they "can")?
3. **Bids do not cap the price.** A coordinator's highest price only decides whether its
   demand counts. The clearing price can end above every bid. Should the highest bid cap it?
4. **Promotional credits pay real operators.** They are used first and fund operator payouts
   in dollars. A platform that also runs an operator turns gifts into cash (75% of face). Fine
   while Haystash is the only operator; a rule is needed before third parties.
5. **Fake light-node work costs other operators.** A platform with no bill still has its
   light nodes' work counted against the operator pool; when the pool is short, everyone else
   is scaled down and the excess goes to the treasury. Should work from a platform with no
   paying spaces be dropped before scaling?
6. **The 10% "counts as independent" threshold** added in fix 5 is my choice. Ten small honest
   operators at 5% each would not count. Posted mode is the safe default, so I erred that way.
