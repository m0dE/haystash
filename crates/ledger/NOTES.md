# haystash-ledger: builder's notes

The dollar side of design 02 (Phases 2 and 3). Pure functions plus a small in-memory journal.
It does no I/O, has no clock (every time is passed in), uses no floating point, and says
nothing about anything other than dollars.

Status: prototype. Tested only by this crate's own tests. Not audited. Nothing is deployed.

## Choices made where the design was silent

### Units and rounding
- Money is `Usd(i64)` in **micro-dollars**. A credit is one cent (10,000 micro-dollars).
  Quantities are `Qty(u64)` in micro-units of whatever unit the field names (space-months,
  GB-months, GB, TB-months). A price is dollars per whole unit.
- **One rounding rule:** every multiplication or division of money rounds **down**. Every
  share paid to anyone is rounded down, and the treasury receives whatever is left, so the parts
  add up to the whole exactly and rounding dust always goes to the treasury. Only protective
  bounds round up: the lower edge of the weekly 10% band, the auction's capacity target
  `T = D / 70%`, and the smallest amount accepted for a discounted credit purchase.
- Amounts print exactly: whole cents as `$1,161.30`, anything else with six decimals. The ledger
  never rounds to cents. Charging a card in whole cents is the billing system's job.

### Platform price list (`pricing`)
- The allowance (1 GB stored, 2 GB traffic) is **per space** and scales with the space-months
  billed. "Stored" means sealed data before copies or coding, filed by the coordinator as
  `stored_gb_months`.
- **Overage is billed on stored data and relay traffic only**, as in the design's sample invoice.
  Section 3.4 also lists a $0.24/GB-month hot overage. It is not billed separately, because the
  hot set is bounded (30 days plus a snapshot) and the stored overage already covers growth.
- "At most once a quarter" means at least 90 days between two effective dates. "Notice" means
  the effective date is at least 60 days after the announcement. The first list needs neither.
- A price lock copies the list in force when it is signed, less an optional discount, for 365
  days. Discounts above 30% are refused (design 02 §9). A lock's agreements must not overlap.
- Prepayment discounts are booked against the `Discounts` external account. A purchase may not
  be cheaper than face value less the same 30% cap.

### Settlement (`settlement`)
The rule is written at the top of `src/settlement.rs`. The main choices:
- **Pools come first.** The gross `C` is split into 75 / 10 / 15 pools (each rounded down).
  Operators, including light nodes, are owed `units × tier price` for their region and tier.
  - If the total owed is **less** than the operator pool, the unused part goes to the treasury.
    This is design §7.3, "the treasury absorbs the gap".
  - If it is **more**, every operator line is scaled down pro rata, so operators never receive
    more than the pool. The design only says the gap is absorbed "inside the quarter". I chose to
    keep the 15% fee whole, so a self-dealer always loses at least 25% of what it pays, and to
    flag the shortfall (`totals.operators_scaled`) so the price list can be fixed next quarter.
    In the design's own numbers the tier prices use exactly 75%, so nothing is scaled.
- **Coordination and audit pool.** Coordinators get 2/3 of the 10% pool, split by the
  space-months they coordinated. Auditors get 1/3, split by audits checked. 2/3 reproduces
  $0.04 of $0.06 in §2.2. With no audits in an epoch, the auditors' third goes to the treasury.
- **Light nodes.** A platform's earnings `L` count against its own gross bill, up to the cap.
  Above the cap the earnings are **forfeited to the treasury**, not carried forward: the cap
  exists so that a platform cannot turn the network into income. If the offset is larger than the
  bill (only possible with a cap above 100%), the surplus is carried forward as an `Earned`
  credit lot or marked for payout in dollars, as the platform chose. A platform with no paying
  spaces has a cap of 0.
- Light-node work is accepted for the **cold tier only** (D1). Rules on how many light nodes a
  space may run (2 per space) belong to node registration and are not checked here.
- **Price-lock reserve:** 2% of gross, taken out of the treasury's part. It cannot exceed the
  protocol fee, which is checked.
- **Records.** There is one usage record per space per epoch. Several work records for the same
  holder, region and tier are added together. Epoch length does not matter to the ledger, because
  the coordinator pro-rates quantities.

### Market (`market`)
- **Mode selection.** Only staked asks count. There must be at least 5 distinct ownership
  groups, and no group may hold more than 1/3 of the staked capacity (an exact comparison).
  Light nodes are price takers, so they count towards neither test. A group counts towards
  the 5 only if it offers at least half an equal share (10% with the placeholders); added in
  review, so that token asks cannot switch a thin market to the auction (see REVIEW.md).
- **Posted mode.** The price does not change while utilisation (used ÷ accepted last week) is
  inside a dead band of 60–75%, taken from §7.2. Outside the band the step is proportional,
  `p × u / 70%`, then clamped to the band and to ±10%. With no previous price it starts at the
  floor. Places go to asks at or below the price, in order of quality score, then by the
  tie-break hash, until the target `T` is filled. The §7.2 condition "more than 5 operators
  waiting" before lowering the price is **not** implemented.
- **Auction.** Implements §7.1 steps 1–5 literally, including "every ask strictly below p in
  full", even when the clamp pushed p above p\*. Leftover units are single micro-units, given in
  the order of `SHA-256("haystash-ledger/tiebreak/v1" ‖ len ‖ operator id ‖ week seed)`.
  Step 6 (24-hour acceptance at the clamped price) is returned as the plain list
  `offered_at_price`. Acceptance happens outside this crate.
- Bids count towards demand only if their highest price is at or above the floor. The bid's
  highest price does not otherwise cap the clearing price, because §7.1 does not say it should.
- **Validation.** One ask per operator, light-node asks priced at 0, a floor above 0, and a
  previous price above 0 (a zero previous price could never move under a ±10% rule).

### Quality score (`quality`)
- The score is the weighted mean of audit pass rate and uptime, in basis points, with weights
  1:1 *(placeholder)*.
- An operator never audited gets a neutral 50% pass rate. Otherwise newcomers could never get
  places, and so could never be audited.
- Network diversity, time in service and stake (named in §7.2) are **not** inputs yet.

### Ledger (`ledger`)
- **Double entry.** Every entry's postings sum to zero. External accounts (bank, payment fees,
  discounts) stand for the outside world.
- **Debt.** A platform's debt account is zero or negative. It can only be pushed negative by a
  `DebtIncurred` entry. The ledger posts that entry automatically when a settlement needs more
  credits than the platform holds: the shortfall becomes an `Advance` lot that the settlement then
  uses up.
- **Order in which credits are used:** promotional, SLA, earned, committed, purchased, advance.
  Within each kind, oldest first. Refundable credits are used last.
- **Expiry.** Purchased and committed credits lapse 730 days after the later of the account's
  last use and the purchase. Promotional and SLA credits expire 365 days after they are granted;
  earned credits 730 days after they are earned. A month is taken as 30 days and a year as
  365 days. Lapsed credits go to the treasury as breakage.
- **Refunds.** Only from `Purchased` lots, within 365 days of purchase, never more than what the
  lot still holds, at the price paid (pro rata) less a payment fee the caller supplies. Refunds
  are refused while the platform owes money: debt comes first.
- **Late payment.** Unpaid amounts are tracked oldest first. "Overdue" counts from the oldest
  unpaid amount plus the platform's payment terms (0 for prepaid, for example 30 for
  pay-as-you-go). Overdue for 30 days stops writes, 90 days makes spaces read-only, and data is
  protected from deletion until 180 days. The ledger only reports these states as flags; it does
  not act on them.
- **Bond before debt.** The platform's bond covers its debt only when `cover_debt_from_bond` is
  called. It is not automatic.
- **Penalties.** Each evidence id can be used once. A cut is never more than the bond. The cut is
  paid out in this order: repair cost to the repairer, then SLA claims as credits, then 10% of the
  cut to the reporter (capped at $1,000, a cap I chose), and the rest goes to a `Forfeited`
  account, never to the treasury.
- **Unbonding.** After a withdrawal request, the 28-day wait must pass. The amount stays in the
  bond, where it can still be cut, until the withdrawal completes.
- **Atomic operations.** Each operation either completes or leaves the ledger unchanged. The
  in-memory version does this by cloning the ledger, which is fine at prototype sizes.

### Commitment (`commitment`)
- The Merkle tree is SHA-256 over payout lines with domain-separated leaves (0x00) and nodes
  (0x01). An odd node at the end of a level is promoted, not duplicated. The leaf encoding is a
  fixed, length-prefixed byte format, documented in the module.
- The report commitment is
  `H("haystash-ledger/report/v1" ‖ epoch ‖ payout_root ‖ H(canonical JSON of report body))`.
- `sha2` is used directly, as the brief asked, rather than going through `haystash-core`. This is
  not a new primitive, only the standard hash.

### Recount (`recount`)
- The recount re-runs `settle` on the raw records it trusts. It then compares the input digest,
  prices, parameters, every platform's gross and net, every space's charge and every payout line.
  It also checks the report's own integrity.
- The **digest makes any change to a record visible**, including fields that do not change any
  amount (for example hot GB-months). The commitment is also compared, so a change anywhere in
  the report is visible. `exact()` means nothing differs. `within(tolerance)` means every
  amount is within the tolerance (1% for the gate), the report is intact, and its epoch,
  parameters and prices are the recount's.
- `verify_integrity` (and so `apply_settlement`) recomputes every line of a report from its
  own numbers, not only conservation (added in review).
- A difference between usage per region and tier and the work credited to holders is listed in
  `metering_mismatches` but is not judged.

## Placeholder values and where they are set

All are in `src/params.rs`. The `Default` implementations hold the design's numbers.

| Value | Field | Default |
|---|---|---|
| Split operators / coordination+audit / fee | `SettlementParams.split` | 75% / 10% / 15% |
| Coordinators' part of the 10% | `Split.coordinator_part` | 2/3 |
| Light-node offset cap | `SettlementParams.offset_cap` | 50% |
| Price-lock reserve | `SettlementParams.price_lock_reserve` | 2% of gross |
| Utilisation target | `MarketParams.target_utilisation` | 70% |
| Weekly move limit | `MarketParams.max_weekly_move` | 10% |
| Posted dead band | `MarketParams.posted_dead_band_low/high` | 60% / 75% |
| Operators before auction | `MarketParams.min_independent_operators` | 5 |
| Largest group share | `MarketParams.max_group_share` | 1/3 |
| Quality weights | `MarketParams.quality_weight_*` | 1 : 1 |
| Price change notice / interval | `CreditParams.price_change_*` | 60 / 90 days |
| Price lock length | `CreditParams.price_lock_days` | 365 days |
| Deepest discount | `CreditParams.max_discount` | 30% |
| Smallest prepaid pack | `CreditParams.min_prepaid_pack` | $1,000 |
| Purchased lapse / promo / earned expiry | `CreditParams.*_days` | 730 / 365 / 730 days |
| Refund window | `CreditParams.refund_window_days` | 365 days |
| Writes stop / read-only / deletion protection | `CreditParams.*_days` | 30 / 90 / 180 days |
| Bonds | `BondParams` | relay $5,000; anchor $10,000 + $500/TB; coordinator $50,000 + $1/space; platform $1,000 + $0.25/light node |
| Cuts | `BondParams` | 0.1%/failed audit + 2× repair; equivocation 25%; false report 3× + 10% |
| Reporter share and cap | `BondParams.reporter_*` | 10%, capped at $1,000 (cap is mine) |
| Unbonding | `BondParams.unbonding_days` | 28 days |
| Phase 3 gate | `GateParams` | 3 operators; $25,000/month; 40% per platform; 6 clean months; 1% |
| Platform list | `PriceList::default()` in `src/pricing.rs` | $0.60/space-month; 1 GB / 2 GB; $0.10 overages |

## Simplified or left out

- **Out of scope here:** SLA computation (the ledger books SLA credits but does not decide
  when they are owed); KYC, sanctions screening and identity checks; tax; currency other than
  US$; card charging and bank transfers.
- **Prices:** the price list is a single global list (no regions on the platform side). Tier
  prices are passed into settlement per epoch, and the ledger does not keep the weekly price
  history itself.
- **Market:** asks carry no minimum commitment and no validity weeks. The 24-hour acceptance in
  step 6 and the graceful exit of non-accepted operators (§7.1 step 8) are left to the
  coordinator. The ±10% band widening "step by step" after switching to the auction is not
  modelled.
- **Operator payouts:** operators are not paid "for pieces already held at p until exit". The
  ledger pays whatever price table the epoch is settled with.
- **Recount and gate:** counting months of clean recounts for the gate is left to the caller.
  `Phase3Evidence.clean_metering_months` is an input.
- **Customer House weight** (net dollars over 12 months) is available as `Ledger::net_paid`, but
  the 10% cap per group is governance's job.
- **Persistence:** the ledger is in memory and serialisable with serde. There is no storage
  layer.

## What I would not trust yet

- **Scaling operators when the pool runs short.** This is my reading of the design. If
  Haystash wants operators always paid the full tier price, with the treasury taking a loss, the
  treasury would need a way to go negative, which this ledger forbids. The owner must decide.
- **Forfeiting earnings above the cap.** The design says the cap "stops a platform from turning
  the network into a source of income". It does not say where the excess goes. I send it to the
  treasury.
- **Posted-mode controller.** The proportional step and the 60–75% dead band are my choices.
  They are not tuned or simulated.
- **Pro-rata scaling and per-line rounding.** Everything conserves exactly, and property tests
  show it. But with many tiny lines, operators lose up to one micro-dollar per line to the
  treasury.
- **Expiry dates measured in days from timestamps, not calendar months.** A real issuer will
  want calendar months and time zones.
- **The in-memory journal clones itself for every operation.** That is correct but O(n). It is
  not a production store.
- **No outside review of any of this.**
