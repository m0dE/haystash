//! A small in-memory ledger: an append-only journal of balanced entries, so every balance
//! can be explained by the entries that touched it.
//!
//! # Accounts and sign rules
//!
//! * Every entry's postings add up to zero (double entry): money only moves.
//! * `External` accounts (the bank, payment fees, issuer discounts) stand for the outside
//!   world and may be negative.
//! * A platform's `PlatformDebt` account is zero or negative (negative = owed to the issuer).
//!   It can only be pushed negative by an explicit `DebtIncurred` entry.
//! * Every other account (credit lots, payables, bonds, treasury, reserve, forfeited) can
//!   never be negative. An operation that would break a rule is refused and changes nothing.
//!
//! # Credits
//!
//! A platform's credits are held in lots (one account per lot) so that expiry and refund
//! rules can follow each purchase. Lots are consumed in this order: promotional, SLA, earned,
//! committed, purchased (oldest first within each kind), so the credits a platform could still
//! get back in cash are used last.

use crate::bonds::{assess, Penalty, PenaltyOutcome};
use crate::error::{LedgerError, Result};
use crate::ids::{EvidenceId, PartyId, PlatformId, Timestamp};
use crate::money::{Rounding, Usd};
use crate::params::Params;
use crate::settlement::{Payee, PayoutKind, SettlementReport};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Id of a credit lot.
pub type LotId = u64;

/// Accounts outside the ledger.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum External {
    /// Dollars in and out by card or bank transfer.
    Bank,
    /// Payment processing fees kept back on refunds.
    PaymentFees,
    /// The issuer's discounts and promotions (credits given for less than face value).
    Discounts,
}

/// A ledger account.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Account {
    /// One lot of a platform's credits.
    Lot(LotId),
    /// What a platform owes; zero or negative.
    PlatformDebt(PlatformId),
    /// Dollars marked for payout to a platform (light-node surplus, penalty shares).
    PlatformPayable(PlatformId),
    /// Dollars owed to an operator or coordinator, awaiting payout.
    Payable(PartyId),
    /// A dollar bond (deposit) held for a party.
    Bond(PartyId),
    Treasury,
    PriceLockReserve,
    /// Penalty remainders, held apart: never the treasury's (design 02 §8).
    Forfeited,
    External(External),
}

impl fmt::Display for Account {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Account::Lot(id) => write!(f, "lot:{id}"),
            Account::PlatformDebt(p) => write!(f, "debt:{p}"),
            Account::PlatformPayable(p) => write!(f, "payable:platform:{p}"),
            Account::Payable(p) => write!(f, "payable:{p}"),
            Account::Bond(p) => write!(f, "bond:{p}"),
            Account::Treasury => f.write_str("treasury"),
            Account::PriceLockReserve => f.write_str("price-lock-reserve"),
            Account::Forfeited => f.write_str("forfeited"),
            Account::External(e) => write!(f, "external:{e:?}"),
        }
    }
}

/// Kinds of credit lot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LotKind {
    /// Prepaid pack: refundable within the window; lapses after long disuse.
    Purchased,
    /// Annual commitment: not refundable; lapses like purchased credits.
    Committed,
    /// Promotional: expires 12 months after grant.
    Promotional,
    /// SLA credits from the treasury or from penalties: expire like promotional credits.
    Sla,
    /// Light-node surplus carried forward: expires 24 months after it is earned.
    Earned,
    /// Credits advanced against debt so a settlement can be booked; never refundable.
    Advance,
}

impl LotKind {
    fn consumption_rank(self) -> u8 {
        match self {
            LotKind::Promotional => 0,
            LotKind::Sla => 1,
            LotKind::Earned => 2,
            LotKind::Committed => 3,
            LotKind::Purchased => 4,
            LotKind::Advance => 5,
        }
    }
}

/// A lot of credits. Its balance is the balance of `Account::Lot(id)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lot {
    pub id: LotId,
    pub platform: PlatformId,
    pub kind: LotKind,
    /// Face value when created.
    pub face: Usd,
    /// Dollars paid for it (purchased and committed lots); refunds are at this price.
    pub paid: Usd,
    pub created: Timestamp,
}

/// What an entry records.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    Purchase,
    PromotionalGrant,
    SlaCredit,
    /// The only entry that may make a platform's debt negative.
    DebtIncurred,
    Settlement {
        epoch: u64,
    },
    DebtPaid,
    BondCoversDebt,
    Refund,
    Lapse,
    Payout,
    SurplusToDollars,
    BondDeposit,
    BondWithdrawal,
    Penalty {
        evidence: EvidenceId,
    },
}

/// One posting: `amount` added to `account` (negative to take away).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Posting {
    pub account: Account,
    pub amount: Usd,
}

/// One journal entry. Its postings add up to zero.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub seq: u64,
    pub at: Timestamp,
    pub kind: EntryKind,
    pub memo: String,
    pub postings: Vec<Posting>,
}

/// An unpaid amount and when it was incurred; paid off oldest first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DebtItem {
    pub incurred_at: Timestamp,
    pub remaining: Usd,
}

/// A platform's account details (balances live in the journal).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformAccount {
    pub id: PlatformId,
    pub opened: Timestamp,
    /// Last epoch start at which the platform had spaces in a settlement.
    pub last_use: Timestamp,
    /// Days after a debt is incurred before it is due (0 for prepaid; e.g. 30 for
    /// pay-as-you-go charged monthly in arrears).
    pub payment_terms_days: u64,
    pub debts: Vec<DebtItem>,
}

/// Service state of a platform that owes money (design 02 §9: a platform stops paying).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceState {
    /// Nothing overdue.
    Current,
    /// Overdue, within the grace period: service continues.
    Grace,
    /// Overdue 30 days: new writes stop.
    WritesStopped,
    /// Overdue 90 days: spaces are read-only; customers are told they can export.
    ReadOnly,
}

/// A platform's standing at a moment. Plain data for the coordinator and relays to act on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Standing {
    pub state: ServiceState,
    /// Total owed (positive).
    pub debt: Usd,
    pub overdue_days: u64,
    pub writes_allowed: bool,
    pub read_only: bool,
    /// Data may not be deleted for non-payment while this is true.
    pub deletion_protected: bool,
    pub credits: Usd,
    pub bond: Usd,
}

/// A pending bond withdrawal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unbonding {
    pub amount: Usd,
    pub requested_at: Timestamp,
}

/// What a platform was charged in a settled epoch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettledCharge {
    pub epoch: u64,
    pub at: Timestamp,
    pub platform: PlatformId,
    pub gross: Usd,
    pub net_due: Usd,
}

/// How a credit purchase is made.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Purchase {
    /// Prepaid pack by invoice (minimum size applies). Refundable within the window.
    Pack,
    /// Annual commitment. Not refundable.
    AnnualCommitment,
}

/// The ledger.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Ledger {
    params: Params,
    entries: Vec<Entry>,
    balances: BTreeMap<Account, Usd>,
    lots: BTreeMap<LotId, Lot>,
    next_lot: LotId,
    platforms: BTreeMap<PlatformId, PlatformAccount>,
    unbonding: BTreeMap<PartyId, Unbonding>,
    evidence: BTreeSet<EvidenceId>,
    settled_epochs: BTreeSet<u64>,
    settled: Vec<SettledCharge>,
    removed: BTreeSet<PartyId>,
}

impl Ledger {
    pub fn new(params: Params) -> Result<Ledger> {
        params.validate()?;
        Ok(Ledger {
            params,
            entries: Vec::new(),
            balances: BTreeMap::new(),
            lots: BTreeMap::new(),
            next_lot: 1,
            platforms: BTreeMap::new(),
            unbonding: BTreeMap::new(),
            evidence: BTreeSet::new(),
            settled_epochs: BTreeSet::new(),
            settled: Vec::new(),
            removed: BTreeSet::new(),
        })
    }

    pub fn params(&self) -> &Params {
        &self.params
    }

    /// Change parameters (a governance or owner decision). Applies to later operations only.
    pub fn set_params(&mut self, params: Params) -> Result<()> {
        params.validate()?;
        self.params = params;
        Ok(())
    }

    // ----- reading -----

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Every account with a balance.
    pub fn balances(&self) -> &BTreeMap<Account, Usd> {
        &self.balances
    }

    pub fn balance(&self, a: &Account) -> Usd {
        self.balances.get(a).copied().unwrap_or_default()
    }

    /// The entries that touched an account, oldest first: the explanation of its balance.
    pub fn explain(&self, a: &Account) -> Vec<&Entry> {
        self.entries
            .iter()
            .filter(|e| e.postings.iter().any(|p| &p.account == a))
            .collect()
    }

    pub fn lot(&self, id: LotId) -> Option<&Lot> {
        self.lots.get(&id)
    }

    pub fn lots_of(&self, p: &PlatformId) -> Vec<&Lot> {
        self.lots.values().filter(|l| &l.platform == p).collect()
    }

    pub fn platform(&self, p: &PlatformId) -> Option<&PlatformAccount> {
        self.platforms.get(p)
    }

    /// All credits a platform holds.
    pub fn credits(&self, p: &PlatformId) -> Usd {
        Usd::saturating_sum(
            self.lots_of(p)
                .iter()
                .map(|l| self.balance(&Account::Lot(l.id))),
        )
    }

    /// What a platform owes, as a positive number.
    pub fn debt(&self, p: &PlatformId) -> Usd {
        Usd(self
            .balance(&Account::PlatformDebt(p.clone()))
            .0
            .saturating_neg())
    }

    pub fn is_removed(&self, p: &PartyId) -> bool {
        self.removed.contains(p)
    }

    pub fn settled_charges(&self) -> &[SettledCharge] {
        &self.settled
    }

    /// Net dollars a platform paid for epochs settled in `[from, to)`, after light-node
    /// offsets. (Design 03's Customer House weight uses this figure over 12 months.)
    pub fn net_paid(&self, p: &PlatformId, from: Timestamp, to: Timestamp) -> Usd {
        Usd::saturating_sum(
            self.settled
                .iter()
                .filter(|s| &s.platform == p && s.at >= from && s.at < to)
                .map(|s| s.net_due),
        )
    }

    /// Gross fees per platform for epochs settled in `[from, to)` (for the Phase 3 gate).
    pub fn fees_by_platform(&self, from: Timestamp, to: Timestamp) -> BTreeMap<PlatformId, Usd> {
        let mut m: BTreeMap<PlatformId, Usd> = BTreeMap::new();
        for s in self.settled.iter().filter(|s| s.at >= from && s.at < to) {
            let e = m.entry(s.platform.clone()).or_default();
            *e = Usd(e.0.saturating_add(s.gross.0));
        }
        m
    }

    /// A platform's standing at `now`.
    pub fn standing(&self, p: &PlatformId, now: Timestamp) -> Result<Standing> {
        let acct = self
            .platforms
            .get(p)
            .ok_or_else(|| LedgerError::UnknownPlatform(p.to_string()))?;
        let c = &self.params.credits;
        // Overdue counts from the oldest unpaid amount, whatever order debts were booked in
        // (settlements may be booked with times out of order).
        let overdue_days = acct
            .debts
            .iter()
            .filter(|d| !d.remaining.is_zero())
            .min_by_key(|d| d.incurred_at)
            .map(|d| {
                let due = d.incurred_at.plus_days(acct.payment_terms_days);
                if now > due {
                    now.days_since(due)
                } else {
                    0
                }
            })
            .unwrap_or(0);
        let debt = self.debt(p);
        let overdue = !debt.is_zero()
            && acct.debts.iter().any(|d| {
                !d.remaining.is_zero() && now > d.incurred_at.plus_days(acct.payment_terms_days)
            });
        let state = if !overdue {
            ServiceState::Current
        } else if overdue_days >= c.read_only_after_days {
            ServiceState::ReadOnly
        } else if overdue_days >= c.writes_stop_after_days {
            ServiceState::WritesStopped
        } else {
            ServiceState::Grace
        };
        Ok(Standing {
            state,
            debt,
            overdue_days,
            writes_allowed: matches!(state, ServiceState::Current | ServiceState::Grace),
            read_only: state == ServiceState::ReadOnly,
            deletion_protected: overdue_days < c.deletion_protected_days,
            credits: self.credits(p),
            bond: self.balance(&Account::Bond(PartyId::Platform(p.clone()))),
        })
    }

    /// Replay the journal from nothing and check every rule; also checks that the replayed
    /// balances equal the stored ones.
    pub fn verify(&self) -> Result<()> {
        let mut b: BTreeMap<Account, i64> = BTreeMap::new();
        for e in &self.entries {
            let sum: i128 = e.postings.iter().map(|p| p.amount.0 as i128).sum();
            if sum != 0 {
                return Err(LedgerError::Unbalanced(sum as i64));
            }
            for p in &e.postings {
                if let Account::PlatformDebt(_) = p.account {
                    if p.amount.is_negative() && e.kind != EntryKind::DebtIncurred {
                        return Err(LedgerError::BadReport(format!(
                            "entry {} makes debt without a debt entry",
                            e.seq
                        )));
                    }
                }
                *b.entry(p.account.clone()).or_default() += p.amount.0;
            }
            for (a, v) in &b {
                check_sign(a, Usd(*v))?;
            }
        }
        for (a, v) in &self.balances {
            if b.get(a).copied().unwrap_or(0) != v.0 {
                return Err(LedgerError::BadReport(format!(
                    "balance of {a} does not replay"
                )));
            }
        }
        Ok(())
    }

    // ----- writing -----

    fn post(
        &mut self,
        at: Timestamp,
        kind: EntryKind,
        memo: String,
        postings: Vec<Posting>,
    ) -> Result<u64> {
        let mut net: BTreeMap<Account, i64> = BTreeMap::new();
        let mut sum: i128 = 0;
        for p in &postings {
            sum += p.amount.0 as i128;
            let e = net.entry(p.account.clone()).or_default();
            *e = e.checked_add(p.amount.0).ok_or(LedgerError::Overflow)?;
        }
        if sum != 0 {
            return Err(LedgerError::Unbalanced(
                sum.clamp(i64::MIN as i128, i64::MAX as i128) as i64,
            ));
        }
        let mut updates = Vec::new();
        for (a, d) in &net {
            if let Account::PlatformDebt(_) = a {
                if *d < 0 && kind != EntryKind::DebtIncurred {
                    return Err(LedgerError::WouldGoNegative(a.to_string()));
                }
            }
            let new = self.balance(a).checked_add(Usd(*d))?;
            check_sign(a, new)?;
            updates.push((a.clone(), new));
        }
        for (a, v) in updates {
            self.balances.insert(a, v);
        }
        let seq = self.entries.len() as u64;
        self.entries.push(Entry {
            seq,
            at,
            kind,
            memo,
            postings: postings
                .into_iter()
                .filter(|p| !p.amount.is_zero())
                .collect(),
        });
        Ok(seq)
    }

    /// Run `f`; if it fails, put everything back as it was.
    fn atomic<T>(&mut self, f: impl FnOnce(&mut Ledger) -> Result<T>) -> Result<T> {
        let saved = self.clone();
        let r = f(self);
        if r.is_err() {
            *self = saved;
        }
        r
    }

    fn new_lot(
        &mut self,
        platform: &PlatformId,
        kind: LotKind,
        face: Usd,
        paid: Usd,
        at: Timestamp,
    ) -> LotId {
        let id = self.next_lot;
        self.next_lot += 1;
        self.lots.insert(
            id,
            Lot {
                id,
                platform: platform.clone(),
                kind,
                face,
                paid,
                created: at,
            },
        );
        id
    }

    fn known(&self, p: &PlatformId) -> Result<()> {
        if self.platforms.contains_key(p) {
            Ok(())
        } else {
            Err(LedgerError::UnknownPlatform(p.to_string()))
        }
    }

    fn positive(a: Usd, what: &str) -> Result<()> {
        if a.0 <= 0 {
            return Err(LedgerError::InvalidInput(format!(
                "{what} must be positive"
            )));
        }
        Ok(())
    }

    /// Open a platform account.
    pub fn open_platform(
        &mut self,
        p: PlatformId,
        at: Timestamp,
        payment_terms_days: u64,
    ) -> Result<()> {
        if self.platforms.contains_key(&p) {
            return Err(LedgerError::InvalidInput(format!(
                "platform {p} already open"
            )));
        }
        self.platforms.insert(
            p.clone(),
            PlatformAccount {
                id: p,
                opened: at,
                last_use: at,
                payment_terms_days,
                debts: Vec::new(),
            },
        );
        Ok(())
    }

    /// Buy credits with face value `face` for `paid` dollars (`paid < face` is a prepayment
    /// discount, at most the discount cap). Returns the new lot.
    pub fn purchase_credits(
        &mut self,
        p: &PlatformId,
        how: Purchase,
        face: Usd,
        paid: Usd,
        at: Timestamp,
    ) -> Result<LotId> {
        self.known(p)?;
        Self::positive(face, "face value")?;
        let c = &self.params.credits;
        if paid.is_negative() || paid > face {
            return Err(LedgerError::InvalidInput(
                "paid must be between 0 and face value".into(),
            ));
        }
        let min_paid = face.mul_bps(
            crate::money::Bps(crate::money::Bps::WHOLE.saturating_sub(c.max_discount.0)),
            Rounding::Up,
        )?;
        if paid < min_paid {
            return Err(LedgerError::PriceRule(
                "discount deeper than the cap".into(),
            ));
        }
        if how == Purchase::Pack && face < c.min_prepaid_pack {
            return Err(LedgerError::InvalidInput(format!(
                "prepaid packs start at {}",
                c.min_prepaid_pack
            )));
        }
        self.atomic(|l| {
            let kind = match how {
                Purchase::Pack => LotKind::Purchased,
                Purchase::AnnualCommitment => LotKind::Committed,
            };
            let id = l.new_lot(p, kind, face, paid, at);
            l.post(
                at,
                EntryKind::Purchase,
                format!("{p} buys {face} of credits for {paid}"),
                vec![
                    Posting {
                        account: Account::External(External::Bank),
                        amount: Usd(-paid.0),
                    },
                    Posting {
                        account: Account::External(External::Discounts),
                        amount: Usd(paid.0 - face.0),
                    },
                    Posting {
                        account: Account::Lot(id),
                        amount: face,
                    },
                ],
            )?;
            Ok(id)
        })
    }

    /// Grant promotional credits (funded by the issuer).
    pub fn grant_promotional(
        &mut self,
        p: &PlatformId,
        amount: Usd,
        at: Timestamp,
    ) -> Result<LotId> {
        self.known(p)?;
        Self::positive(amount, "grant")?;
        self.atomic(|l| {
            let id = l.new_lot(p, LotKind::Promotional, amount, Usd::ZERO, at);
            l.post(
                at,
                EntryKind::PromotionalGrant,
                format!("promotional credits for {p}"),
                vec![
                    Posting {
                        account: Account::External(External::Discounts),
                        amount: Usd(-amount.0),
                    },
                    Posting {
                        account: Account::Lot(id),
                        amount,
                    },
                ],
            )?;
            Ok(id)
        })
    }

    /// SLA credits, paid from the treasury (design 02 §4).
    pub fn sla_credit(&mut self, p: &PlatformId, amount: Usd, at: Timestamp) -> Result<LotId> {
        self.known(p)?;
        Self::positive(amount, "SLA credit")?;
        self.atomic(|l| {
            let id = l.new_lot(p, LotKind::Sla, amount, Usd::ZERO, at);
            l.post(
                at,
                EntryKind::SlaCredit,
                format!("SLA credits for {p} from the treasury"),
                vec![
                    Posting {
                        account: Account::Treasury,
                        amount: Usd(-amount.0),
                    },
                    Posting {
                        account: Account::Lot(id),
                        amount,
                    },
                ],
            )?;
            Ok(id)
        })
    }

    fn consumption_order(&self, p: &PlatformId) -> Vec<LotId> {
        let mut v: Vec<&Lot> = self
            .lots
            .values()
            .filter(|l| &l.platform == p && self.balance(&Account::Lot(l.id)).0 > 0)
            .collect();
        v.sort_by_key(|l| (l.kind.consumption_rank(), l.created, l.id));
        v.into_iter().map(|l| l.id).collect()
    }

    /// Book a settlement report. The report must be intact and settled under this ledger's
    /// parameters, and its epoch not already booked. A platform without enough credits gets
    /// an explicit debt entry for the shortfall first.
    pub fn apply_settlement(&mut self, report: &SettlementReport, at: Timestamp) -> Result<u64> {
        report.verify_integrity()?;
        if report.params != self.params.settlement {
            return Err(LedgerError::BadReport(
                "report was settled under other parameters".into(),
            ));
        }
        if self.settled_epochs.contains(&report.epoch.id) {
            return Err(LedgerError::AlreadySettled(report.epoch.id));
        }
        // A platform must have an account only if something is booked for it. A platform line
        // with nothing to book (for example light-node work under a platform id that has no
        // spaces and no account, all of it forfeited) must not stop the whole epoch.
        for pl in &report.platforms {
            if pl.spaces > 0 || !pl.net_due.is_zero() || !pl.surplus.is_zero() {
                self.known(&pl.platform)?;
            }
        }
        self.atomic(|l| {
            let mut postings = Vec::new();
            for pl in &report.platforms {
                if pl.net_due.is_zero() {
                    continue;
                }
                let available = l.credits(&pl.platform);
                let shortfall = pl.net_due.checked_sub(available)?;
                if shortfall.0 > 0 {
                    let adv = l.new_lot(&pl.platform, LotKind::Advance, shortfall, Usd::ZERO, at);
                    l.post(
                        at,
                        EntryKind::DebtIncurred,
                        format!(
                            "{} owes {shortfall} for epoch {}",
                            pl.platform, report.epoch.id
                        ),
                        vec![
                            Posting {
                                account: Account::PlatformDebt(pl.platform.clone()),
                                amount: Usd(-shortfall.0),
                            },
                            Posting {
                                account: Account::Lot(adv),
                                amount: shortfall,
                            },
                        ],
                    )?;
                    l.platforms
                        .get_mut(&pl.platform)
                        .expect("checked")
                        .debts
                        .push(DebtItem {
                            incurred_at: at,
                            remaining: shortfall,
                        });
                    // Keep oldest first, so payments always clear the oldest amount.
                    l.platforms
                        .get_mut(&pl.platform)
                        .expect("checked")
                        .debts
                        .sort_by_key(|d| d.incurred_at);
                }
                let mut left = pl.net_due;
                for id in l.consumption_order(&pl.platform) {
                    if left.is_zero() {
                        break;
                    }
                    let take = l.balance(&Account::Lot(id)).min(left);
                    left = left.checked_sub(take)?;
                    postings.push(Posting {
                        account: Account::Lot(id),
                        amount: Usd(-take.0),
                    });
                }
                if !left.is_zero() {
                    return Err(LedgerError::BadReport("could not cover net due".into()));
                }
            }
            for line in &report.payouts {
                let account = match (&line.payee, line.kind) {
                    (Payee::Treasury, _) => Account::Treasury,
                    (Payee::PriceLockReserve, _) => Account::PriceLockReserve,
                    (Payee::Party(PartyId::Platform(p)), PayoutKind::LightNodeCarryForward) => {
                        Account::Lot(l.new_lot(p, LotKind::Earned, line.amount, Usd::ZERO, at))
                    }
                    (Payee::Party(PartyId::Platform(p)), PayoutKind::LightNodeDollarPayout) => {
                        Account::PlatformPayable(p.clone())
                    }
                    (Payee::Party(PartyId::Platform(_)), _) => {
                        return Err(LedgerError::BadReport(
                            "platform paid for operator work".into(),
                        ))
                    }
                    (Payee::Party(party), _) => Account::Payable(party.clone()),
                };
                postings.push(Posting {
                    account,
                    amount: line.amount,
                });
            }
            let seq = l.post(
                at,
                EntryKind::Settlement {
                    epoch: report.epoch.id,
                },
                format!(
                    "settlement of epoch {} ({})",
                    report.epoch.id, report.commitment
                ),
                postings,
            )?;
            for pl in &report.platforms {
                if pl.spaces > 0 {
                    let a = l.platforms.get_mut(&pl.platform).expect("checked");
                    a.last_use = a.last_use.max(report.epoch.start);
                }
                l.settled.push(SettledCharge {
                    epoch: report.epoch.id,
                    at: report.epoch.start,
                    platform: pl.platform.clone(),
                    gross: pl.gross,
                    net_due: pl.net_due,
                });
            }
            l.settled_epochs.insert(report.epoch.id);
            Ok(seq)
        })
    }

    fn reduce_debt_items(&mut self, p: &PlatformId, mut amount: Usd) {
        let acct = self.platforms.get_mut(p).expect("known");
        for d in acct.debts.iter_mut() {
            if amount.is_zero() {
                break;
            }
            let take = d.remaining.min(amount);
            d.remaining = Usd(d.remaining.0 - take.0);
            amount = Usd(amount.0 - take.0);
        }
        acct.debts.retain(|d| !d.remaining.is_zero());
    }

    /// The platform pays (part of) its debt.
    pub fn pay_debt(&mut self, p: &PlatformId, amount: Usd, at: Timestamp) -> Result<u64> {
        self.known(p)?;
        Self::positive(amount, "payment")?;
        if amount > self.debt(p) {
            return Err(LedgerError::InvalidInput("payment exceeds debt".into()));
        }
        self.atomic(|l| {
            let seq = l.post(
                at,
                EntryKind::DebtPaid,
                format!("{p} pays {amount} of debt"),
                vec![
                    Posting {
                        account: Account::External(External::Bank),
                        amount: Usd(-amount.0),
                    },
                    Posting {
                        account: Account::PlatformDebt(p.clone()),
                        amount,
                    },
                ],
            )?;
            l.reduce_debt_items(p, amount);
            Ok(seq)
        })
    }

    /// Use the platform's bond to pay its debt (design 02 §9: the bond covers outstanding
    /// debt first). Returns the amount covered.
    pub fn cover_debt_from_bond(&mut self, p: &PlatformId, at: Timestamp) -> Result<Usd> {
        self.known(p)?;
        let bond = Account::Bond(PartyId::Platform(p.clone()));
        let x = self.balance(&bond).min(self.debt(p));
        if x.is_zero() {
            return Ok(Usd::ZERO);
        }
        self.atomic(|l| {
            l.post(
                at,
                EntryKind::BondCoversDebt,
                format!("bond of {p} covers {x} of debt"),
                vec![
                    Posting {
                        account: bond.clone(),
                        amount: Usd(-x.0),
                    },
                    Posting {
                        account: Account::PlatformDebt(p.clone()),
                        amount: x,
                    },
                ],
            )?;
            l.reduce_debt_items(p, x);
            Ok(x)
        })
    }

    /// Refund `face` of unused credits from a purchased lot, at the price paid, less the
    /// payment fee. Returns the dollars sent back. Refused for committed, promotional, SLA,
    /// earned or advanced credits, after the refund window, while the platform owes money,
    /// or for more than the lot still holds.
    pub fn refund(
        &mut self,
        p: &PlatformId,
        lot: LotId,
        face: Usd,
        payment_fee: Usd,
        at: Timestamp,
    ) -> Result<Usd> {
        self.known(p)?;
        Self::positive(face, "refund")?;
        let l = self
            .lots
            .get(&lot)
            .ok_or(LedgerError::UnknownLot(lot))?
            .clone();
        if &l.platform != p {
            return Err(LedgerError::Refund(
                "lot belongs to another platform".into(),
            ));
        }
        if l.kind != LotKind::Purchased {
            return Err(LedgerError::Refund(format!(
                "{:?} credits are not refundable",
                l.kind
            )));
        }
        if at > l.created.plus_days(self.params.credits.refund_window_days) {
            return Err(LedgerError::Refund("refund window has passed".into()));
        }
        if !self.debt(p).is_zero() {
            return Err(LedgerError::Refund("platform owes money".into()));
        }
        if face > self.balance(&Account::Lot(lot)) {
            return Err(LedgerError::Refund("more than the unused credits".into()));
        }
        let at_price = face.mul_ratio(l.paid.0 as u64, l.face.0 as u64, Rounding::Down)?;
        if payment_fee.is_negative() || payment_fee > at_price {
            return Err(LedgerError::Refund("bad payment fee".into()));
        }
        let cash = at_price.checked_sub(payment_fee)?;
        self.atomic(|led| {
            led.post(
                at,
                EntryKind::Refund,
                format!("refund of {face} of credits to {p}"),
                vec![
                    Posting {
                        account: Account::Lot(lot),
                        amount: Usd(-face.0),
                    },
                    Posting {
                        account: Account::External(External::Bank),
                        amount: cash,
                    },
                    Posting {
                        account: Account::External(External::PaymentFees),
                        amount: payment_fee,
                    },
                    Posting {
                        account: Account::External(External::Discounts),
                        amount: Usd(face.0 - at_price.0),
                    },
                ],
            )?;
            Ok(cash)
        })
    }

    /// Lapse every lot whose time is up at `at` (design 02 §4); lapsed credits go to the
    /// treasury as breakage. Returns the lots lapsed.
    pub fn expire_lapsed(&mut self, at: Timestamp) -> Result<Vec<LotId>> {
        let c = self.params.credits.clone();
        let mut due = Vec::new();
        for l in self.lots.values() {
            let bal = self.balance(&Account::Lot(l.id));
            if bal.0 <= 0 {
                continue;
            }
            let ends = match l.kind {
                LotKind::Purchased | LotKind::Committed => {
                    let last = self
                        .platforms
                        .get(&l.platform)
                        .map(|a| a.last_use)
                        .unwrap_or(l.created);
                    Some(last.max(l.created).plus_days(c.purchased_lapse_days))
                }
                LotKind::Promotional | LotKind::Sla => {
                    Some(l.created.plus_days(c.promotional_expiry_days))
                }
                LotKind::Earned => Some(l.created.plus_days(c.earned_expiry_days)),
                LotKind::Advance => None,
            };
            if ends.is_some_and(|e| e <= at) {
                due.push((l.id, bal));
            }
        }
        self.atomic(|led| {
            for (id, bal) in &due {
                led.post(
                    at,
                    EntryKind::Lapse,
                    format!("lot {id} lapses"),
                    vec![
                        Posting {
                            account: Account::Lot(*id),
                            amount: Usd(-bal.0),
                        },
                        Posting {
                            account: Account::Treasury,
                            amount: *bal,
                        },
                    ],
                )?;
            }
            Ok(due.iter().map(|d| d.0).collect())
        })
    }

    /// Pay an operator or coordinator (or a platform's payable) out to its bank.
    pub fn pay_out(&mut self, party: &PartyId, amount: Usd, at: Timestamp) -> Result<u64> {
        Self::positive(amount, "payout")?;
        let acct = payable_of(party);
        self.atomic(|l| {
            l.post(
                at,
                EntryKind::Payout,
                format!("payout to {party}"),
                vec![
                    Posting {
                        account: acct.clone(),
                        amount: Usd(-amount.0),
                    },
                    Posting {
                        account: Account::External(External::Bank),
                        amount,
                    },
                ],
            )
        })
    }

    /// Turn earned (carried-forward) credits into dollars owed to the platform, on request.
    pub fn surplus_to_dollars(
        &mut self,
        p: &PlatformId,
        lot: LotId,
        amount: Usd,
        at: Timestamp,
    ) -> Result<u64> {
        self.known(p)?;
        Self::positive(amount, "amount")?;
        let l = self.lots.get(&lot).ok_or(LedgerError::UnknownLot(lot))?;
        if &l.platform != p || l.kind != LotKind::Earned {
            return Err(LedgerError::InvalidInput(
                "only a platform's own earned credits".into(),
            ));
        }
        self.atomic(|led| {
            led.post(
                at,
                EntryKind::SurplusToDollars,
                format!("earned credits of {p} to dollars"),
                vec![
                    Posting {
                        account: Account::Lot(lot),
                        amount: Usd(-amount.0),
                    },
                    Posting {
                        account: Account::PlatformPayable(p.clone()),
                        amount,
                    },
                ],
            )
        })
    }

    /// Deposit a dollar bond.
    pub fn deposit_bond(&mut self, party: &PartyId, amount: Usd, at: Timestamp) -> Result<u64> {
        Self::positive(amount, "bond")?;
        if let PartyId::Platform(p) = party {
            self.known(p)?;
        }
        self.atomic(|l| {
            l.post(
                at,
                EntryKind::BondDeposit,
                format!("bond from {party}"),
                vec![
                    Posting {
                        account: Account::External(External::Bank),
                        amount: Usd(-amount.0),
                    },
                    Posting {
                        account: Account::Bond(party.clone()),
                        amount,
                    },
                ],
            )
        })
    }

    /// Ask to withdraw bond; it can be completed after the unbonding period. The amount stays
    /// in the bond (and can still be cut) until then.
    pub fn request_unbond(&mut self, party: &PartyId, amount: Usd, at: Timestamp) -> Result<()> {
        Self::positive(amount, "unbond")?;
        if amount > self.balance(&Account::Bond(party.clone())) {
            return Err(LedgerError::Bond("more than the bond".into()));
        }
        self.unbonding.insert(
            party.clone(),
            Unbonding {
                amount,
                requested_at: at,
            },
        );
        Ok(())
    }

    /// Complete a withdrawal after the unbonding period. Pays out what is left of the
    /// requested amount after any cuts. Returns it.
    pub fn complete_unbond(&mut self, party: &PartyId, at: Timestamp) -> Result<Usd> {
        let u = self
            .unbonding
            .get(party)
            .cloned()
            .ok_or_else(|| LedgerError::Bond("no withdrawal requested".into()))?;
        if at < u.requested_at.plus_days(self.params.bonds.unbonding_days) {
            return Err(LedgerError::Bond("unbonding period not over".into()));
        }
        let bond = Account::Bond(party.clone());
        let x = u.amount.min(self.balance(&bond));
        self.atomic(|l| {
            if !x.is_zero() {
                l.post(
                    at,
                    EntryKind::BondWithdrawal,
                    format!("bond returned to {party}"),
                    vec![
                        Posting {
                            account: bond.clone(),
                            amount: Usd(-x.0),
                        },
                        Posting {
                            account: Account::External(External::Bank),
                            amount: x,
                        },
                    ],
                )?;
            }
            l.unbonding.remove(party);
            Ok(x)
        })
    }

    /// Apply a penalty from evidence. Each evidence id can be used once.
    pub fn apply_penalty(&mut self, pen: &Penalty, at: Timestamp) -> Result<PenaltyOutcome> {
        if self.evidence.contains(&pen.evidence) {
            return Err(LedgerError::EvidenceReused(pen.evidence.to_string()));
        }
        for (p, _) in &pen.sla_claims {
            self.known(p)?;
        }
        let bond = Account::Bond(pen.offender.clone());
        let out = assess(pen, self.balance(&bond), &self.params.bonds)?;
        self.atomic(|l| {
            let mut postings = vec![
                Posting {
                    account: bond.clone(),
                    amount: Usd(-out.cut.0),
                },
                Posting {
                    account: Account::Forfeited,
                    amount: out.forfeited,
                },
            ];
            if let Some(r) = &pen.repairer {
                postings.push(Posting {
                    account: payable_of(r),
                    amount: out.to_repairer,
                });
            }
            if let Some(r) = &pen.reporter {
                postings.push(Posting {
                    account: payable_of(r),
                    amount: out.to_reporter,
                });
            }
            for (p, a) in &out.sla {
                let id = l.new_lot(p, LotKind::Sla, *a, Usd::ZERO, at);
                postings.push(Posting {
                    account: Account::Lot(id),
                    amount: *a,
                });
            }
            l.post(
                at,
                EntryKind::Penalty {
                    evidence: pen.evidence.clone(),
                },
                format!("penalty on {} ({:?})", pen.offender, pen.fault),
                postings,
            )?;
            l.evidence.insert(pen.evidence.clone());
            if out.remove {
                l.removed.insert(pen.offender.clone());
            }
            Ok(out.clone())
        })
    }
}

fn payable_of(p: &PartyId) -> Account {
    match p {
        PartyId::Platform(id) => Account::PlatformPayable(id.clone()),
        other => Account::Payable(other.clone()),
    }
}

fn check_sign(a: &Account, v: Usd) -> Result<()> {
    match a {
        Account::External(_) => Ok(()),
        Account::PlatformDebt(_) if v.0 > 0 => Err(LedgerError::InvalidInput(format!(
            "{a} cannot be in credit"
        ))),
        Account::PlatformDebt(_) => Ok(()),
        _ if v.is_negative() => Err(LedgerError::WouldGoNegative(a.to_string())),
        _ => Ok(()),
    }
}
