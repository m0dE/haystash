//! Epoch work, driven by [`Coordinator::tick`]: close the epoch's audits (silence is a
//! timeout), settle the epoch into the ledger, declare lost nodes, publish the next node list
//! and beacon, issue the new epoch's audits, run lazy repair. Time comes from the injected
//! clock only.

use crate::config::{DAY_MS, MONTH_MS};
use crate::coordinator::{check_status_report, h, meta_get, meta_set, Coordinator, SegRow};
use crate::error::{Error, Result};
use crate::types::*;
use haystash_core::crypto::VerifyKey;
use haystash_core::Claim;
use haystash_ledger::market::{run_round, Ask, Bid, MarketRound, RoundOutcome};
use haystash_ledger::settlement::{settle, PlatformTerms, SurplusPreference};
use haystash_ledger::usage::{
    AuditRecord, EpochInfo, Holder, SettlementInput, TierPrice, TierPrices, UsageRecord, WorkRecord,
};
use haystash_ledger::{
    Bps, CoordinatorId, GroupId, NodeId, OperatorId, PartyId, PlatformId, Qty, Region, SpaceId,
    Tier, Timestamp, Usd,
};
use haystash_node::client::AnchorClient;
use haystash_node::wire::KIND_AUDIT_ORDER;
use haystash_pieces::audit::{
    answered_in_time, pick_audits, verify_answer, Challenge, FaultKind, FaultReport, Verdict,
};
use haystash_pieces::coding::rebuild;
use haystash_pieces::hash::claim_hash;
use haystash_pieces::placement::locate;
use haystash_pieces::recut::{countersign_recut, make_recut, open_recut};
use haystash_pieces::registry::NodeKind;
use haystash_pieces::repair::{place_repair, plan_repair, Health, PieceHealth, RepairParams};
use haystash_pieces::{PieceDescriptor, H32};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

/// Sealed GB-months (micro-units) of `bytes` held for `ms`.
pub fn gb_months(bytes: u64, ms: u64) -> Qty {
    Qty((bytes as u128 * ms as u128 * 1_000_000 / (1_000_000_000u128 * MONTH_MS as u128)) as u64)
}

/// GB (micro-units) of `bytes`.
pub fn gb(bytes: u64) -> Qty {
    Qty(bytes / 1_000)
}

/// Space-months (micro-units) of an epoch of `ms`.
pub fn months(ms: u64) -> Qty {
    Qty((ms as u128 * 1_000_000 / MONTH_MS as u128) as u64)
}

#[derive(Serialize, Deserialize, Clone, Debug)]
struct PriceState {
    week: u64,
    prices: TierPrices,
    outcomes: Vec<RoundOutcome>,
}

/// The outcome of one answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Judged {
    Pass,
    Fail,
    NoAnswer,
    Ignored,
}

struct ChallengeRow {
    epoch: u64,
    node: String,
    segment: H32,
    challenge: Challenge,
}

impl Coordinator {
    /// Do whatever is due by the clock. Safe to call at any time and from a timer.
    pub async fn tick(&self) -> Result<TickReport> {
        let _g = self.inner.tick_lock.lock().await;
        let mut rep = TickReport::default();
        let cur = self.epoch();
        let mut last = self.published_epoch();
        if last < cur {
            self.ping_anchors().await?;
        }
        while last < cur {
            let next = last + 1;
            self.close_audits(last, &mut rep)?;
            match self.settle_epoch(last) {
                Ok(()) => rep.settled.push(last),
                Err(e) => rep.errors.push(format!("settling epoch {last}: {e}")),
            }
            self.declare_losses(&mut rep)?;
            self.publish_list(next)?;
            meta_set(&self.db(), "last_epoch", &next.to_string())?;
            rep.started.push(next);
            if next == cur {
                self.issue_audits(next, &mut rep).await?;
            }
            last = next;
        }
        rep.epoch = cur;
        self.send_deletions_to_anchors().await?;
        self.cleanup(cur)?;
        self.repairs(cur, &mut rep).await?;
        Ok(rep)
    }

    // ---- Audits --------------------------------------------------------------------------------

    fn challenge_row(&self, id: &str, open_only: bool) -> Result<Option<ChallengeRow>> {
        let sql = if open_only {
            "SELECT epoch, node, segment, challenge FROM challenges
             WHERE id = ?1 AND (outcome IS NULL OR outcome = 'refused')"
        } else {
            "SELECT epoch, node, segment, challenge FROM challenges WHERE id = ?1"
        };
        let r: Option<(i64, String, String, String)> = self
            .db()
            .query_row(sql, params![id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .optional()?;
        r.map(|(e, n, s, c)| {
            Ok(ChallengeRow {
                epoch: e as u64,
                node: n,
                segment: h(&s)?,
                challenge: serde_json::from_str(&c)?,
            })
        })
        .transpose()
    }

    fn set_outcome(&self, id: &str, outcome: &str) -> Result<()> {
        self.db().execute(
            "UPDATE challenges SET outcome = ?2 WHERE id = ?1",
            params![id, outcome],
        )?;
        Ok(())
    }

    fn file_fault(
        &self,
        row: &ChallengeRow,
        piece: PieceDescriptor,
        fault: FaultKind,
    ) -> Result<()> {
        let provable = matches!(fault, FaultKind::WrongAnswer { .. });
        let report = FaultReport {
            challenge: row.challenge.clone(),
            piece,
            fault,
            at_ms: self.now_ms(),
        };
        let ev = report.sign(&self.inner.key);
        self.db().execute(
            "INSERT INTO faults (epoch, node, blind, idx, provable, evidence)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                row.epoch as i64,
                row.node,
                piece.blind_id.to_b64(),
                piece.index as i64,
                provable as i64,
                serde_json::to_string(&ev)?
            ],
        )?;
        Ok(())
    }

    /// Judge a node's answer to an open challenge. Only a node-signed wrong answer is a fault;
    /// an unsigned, misdirected or missing answer is "no answer" (it times out at epoch end).
    pub(crate) fn record_answer(
        &self,
        id: &str,
        node: &str,
        vk: &VerifyKey,
        answer: Option<&Claim>,
    ) -> Result<Judged> {
        let Some(row) = self.challenge_row(id, true)? else {
            return Ok(Judged::Ignored);
        };
        if row.node != node {
            return Ok(Judged::Ignored);
        }
        let Some(seg) = self.seg_by_id(&row.segment)? else {
            return Ok(Judged::Ignored);
        };
        let Some(desc) = seg.descriptor(row.challenge.index) else {
            return Ok(Judged::Ignored);
        };
        let Some(a) = answer else {
            self.set_outcome(id, "refused")?;
            return Ok(Judged::NoAnswer);
        };
        match verify_answer(a, vk, &row.challenge, &desc) {
            Ok(Verdict::Pass) => {
                self.set_outcome(id, "pass")?;
                self.update_piece_state(
                    &seg.id,
                    desc.index,
                    node,
                    &[SlotState::Ok, SlotState::Offline],
                    SlotState::Ok,
                )?;
                self.seen(node)?;
                self.db().execute(
                    "UPDATE nodes SET missed_since_ms = NULL WHERE id = ?1",
                    params![node],
                )?;
                Ok(Judged::Pass)
            }
            Ok(Verdict::Fail(why)) => {
                tracing::warn!(%node, index = desc.index, "audit failed: {why}");
                self.set_outcome(id, "fail")?;
                self.update_piece_state(
                    &seg.id,
                    desc.index,
                    node,
                    &[SlotState::Ok, SlotState::Offline, SlotState::Pending],
                    SlotState::Corrupt,
                )?;
                self.file_fault(&row, desc, FaultKind::WrongAnswer { answer: a.clone() })?;
                self.seen(node)?;
                Ok(Judged::Fail)
            }
            Err(_) => {
                self.set_outcome(id, "refused")?;
                Ok(Judged::NoAnswer)
            }
        }
    }

    /// Silence: the challenge timed out. Not evidence of anything (design 01 §7.1).
    fn record_timeout(&self, id: &str) -> Result<()> {
        let Some(row) = self.challenge_row(id, true)? else {
            return Ok(());
        };
        self.set_outcome(id, "timeout")?;
        // Start (or keep) the node's missed-audit clock: a node that stays reachable but never
        // proves it holds its pieces is lost after the same timeout as a silent one.
        self.db().execute(
            "UPDATE nodes SET missed_since_ms = COALESCE(missed_since_ms, ?2) WHERE id = ?1",
            params![row.node, self.now_ms() as i64],
        )?;
        if let Some(seg) = self.seg_by_id(&row.segment)? {
            if let Some(desc) = seg.descriptor(row.challenge.index) {
                self.update_piece_state(
                    &seg.id,
                    desc.index,
                    &row.node,
                    &[SlotState::Ok],
                    SlotState::Offline,
                )?;
                self.file_fault(&row, desc, FaultKind::NoAnswer)?;
            }
        }
        Ok(())
    }

    fn seen(&self, node: &str) -> Result<()> {
        self.db().execute(
            "UPDATE nodes SET last_seen_ms = ?2 WHERE id = ?1",
            params![node, self.now_ms() as i64],
        )?;
        Ok(())
    }

    fn close_audits(&self, epoch: u64, rep: &mut TickReport) -> Result<()> {
        let ids: Vec<String> = {
            let db = self.db();
            let mut st = db.prepare(
                "SELECT id FROM challenges WHERE epoch = ?1 AND (outcome IS NULL OR outcome = 'refused')",
            )?;
            let v = st
                .query_map(params![epoch as i64], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<String>>>()?;
            v
        };
        for id in ids {
            self.record_timeout(&id)?;
            rep.audit_timeouts += 1;
        }
        Ok(())
    }

    async fn issue_audits(&self, epoch: u64, rep: &mut TickReport) -> Result<()> {
        let (_, beacon) = self.list_and_beacon(epoch)?;
        let segs: HashMap<String, SegRow> = self
            .live_segments()?
            .into_iter()
            .map(|s| (s.id.to_b64(), s))
            .collect();
        let held: Vec<(String, String, i64)> = {
            let db = self.db();
            let mut st = db.prepare(
                "SELECT node, segment, idx FROM pieces
                 WHERE node IS NOT NULL AND state IN ('ok','offline')",
            )?;
            let v = st
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            v
        };
        let mut by_node: BTreeMap<String, Vec<(PieceDescriptor, H32)>> = BTreeMap::new();
        for (node, seg, idx) in held {
            if let Some(s) = segs.get(&seg) {
                if let Some(d) = s.descriptor(idx as u16) {
                    by_node.entry(node).or_default().push((d, s.id));
                }
            }
        }
        let params_a = self.inner.cfg.audit;
        let now = self.now_ms();
        let mut anchor_jobs = Vec::new();
        for n in self.all_nodes()? {
            if n.lost() {
                continue;
            }
            let held = by_node.remove(&n.id).unwrap_or_default();
            let descs: Vec<PieceDescriptor> = held.iter().map(|x| x.0).collect();
            for d in pick_audits(&beacon, epoch, &n.id, &descs, params_a.pieces_per_node) {
                let seg = held.iter().find(|x| x.0 == d).map(|x| x.1).expect("picked");
                let ch =
                    Challenge::derive(&beacon, epoch, &n.id, &d, params_a.blocks_per_challenge);
                let id = ch.id().to_b64();
                let order = Claim::sign(&self.inner.key, KIND_AUDIT_ORDER, &ch);
                self.db().execute(
                    "INSERT OR IGNORE INTO challenges
                     (id, epoch, node, segment, idx, challenge, order_claim, issued_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![
                        id,
                        epoch as i64,
                        n.id,
                        seg.to_b64(),
                        d.index as i64,
                        serde_json::to_string(&ch)?,
                        serde_json::to_string(&order)?,
                        now as i64
                    ],
                )?;
                rep.audits_issued += 1;
                if n.kind == NodeKind::Anchor {
                    let client = n.url.as_deref().map(|u| self.anchor(u, &n.id));
                    anchor_jobs.push((n.id.clone(), client, n.vk()?, id, order));
                }
            }
        }
        let answers = futures::future::join_all(anchor_jobs.into_iter().map(
            |(node, client, vk, id, order)| async move {
                let ans = match client {
                    Some(c) => c.audit(&order).await.ok(),
                    None => None,
                };
                (node, vk, id, ans)
            },
        ))
        .await;
        let received = self.now_ms();
        for (node, vk, id, ans) in answers {
            let in_time = answered_in_time(NodeKind::Anchor, now, received, &params_a);
            match ans {
                Some(a) if in_time => match self.record_answer(&id, &node, &vk, Some(&a))? {
                    Judged::Pass => rep.audits_passed += 1,
                    Judged::Fail => rep.audits_failed += 1,
                    Judged::NoAnswer => {
                        self.record_timeout(&id)?;
                        rep.audit_timeouts += 1;
                    }
                    Judged::Ignored => {}
                },
                _ => {
                    self.record_timeout(&id)?;
                    rep.audit_timeouts += 1;
                }
            }
        }
        Ok(())
    }

    /// Liveness and room of every anchor (anchors with no pieces get no challenge). Run before
    /// losses are declared, so that time the coordinator itself was down is not counted
    /// against anchors that are up: otherwise a coordinator outage longer than the anchor loss
    /// timeout would mark every anchor lost for good on restart.
    async fn ping_anchors(&self) -> Result<()> {
        let now = self.now_ms();
        let anchors: Vec<(String, Option<String>)> = self
            .all_nodes()?
            .into_iter()
            .filter(|n| n.kind == NodeKind::Anchor && !n.lost())
            .map(|n| (n.id, n.url))
            .collect();
        let http = self.inner.http.clone();
        let pings = futures::future::join_all(anchors.into_iter().map(|(id, url)| {
            let http = http.clone();
            async move {
                let st = match url {
                    Some(u) => AnchorClient::with_http(u, http).status().await.ok(),
                    None => None,
                };
                (id, st)
            }
        }))
        .await;
        for (id, st) in pings {
            // A report for another node, or an oversized one, is not taken as a sign of life.
            if let Some(st) = st.filter(|s| s.node == id && check_status_report(s).is_ok()) {
                self.db().execute(
                    "UPDATE nodes SET last_seen_ms = ?2, report = ?3, full = ?4 WHERE id = ?1",
                    params![
                        id,
                        now as i64,
                        serde_json::to_string(&st)?,
                        (st.full || st.traffic_exhausted) as i64
                    ],
                )?;
            }
        }
        Ok(())
    }

    /// Audit outcomes of an epoch: `(pass, fail, timeout, open)`.
    pub fn audit_counts(&self, epoch: u64) -> Result<(u64, u64, u64, u64)> {
        let db = self.db();
        let count = |o: &str| -> Result<u64> {
            Ok(db.query_row(
                "SELECT COUNT(*) FROM challenges WHERE epoch = ?1 AND outcome = ?2",
                params![epoch as i64, o],
                |r| r.get::<_, i64>(0),
            )? as u64)
        };
        let open: i64 = db.query_row(
            "SELECT COUNT(*) FROM challenges WHERE epoch = ?1 AND (outcome IS NULL OR outcome = 'refused')",
            params![epoch as i64],
            |r| r.get(0),
        )?;
        Ok((
            count("pass")?,
            count("fail")?,
            count("timeout")?,
            open as u64,
        ))
    }

    // ---- Losses ----------------------------------------------------------------------------------

    /// A node is lost when it has been silent for its loss timeout, or when it has held pieces
    /// but left every audit unanswered for that long (design 01 §5.7: lost after it "misses
    /// audits" for 7 days / 24 hours). Polling or answering status alone does not keep a node
    /// alive: otherwise a node could drop its pieces, keep polling, refuse every audit, and
    /// be paid for "offline" pieces forever while they are never repaired.
    fn declare_losses(&self, rep: &mut TickReport) -> Result<()> {
        let now = self.now_ms();
        let holding: BTreeMap<String, i64> = {
            let db = self.db();
            let mut st = db.prepare(
                "SELECT node, COUNT(*) FROM pieces WHERE node IS NOT NULL
                 AND state IN ('ok','offline') GROUP BY node",
            )?;
            let v = st
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<BTreeMap<_, _>>>()?;
            v
        };
        for n in self.all_nodes()? {
            if n.lost() {
                continue;
            }
            let timeout = match n.kind {
                NodeKind::Light => self.inner.cfg.light_loss_ms,
                _ => self.inner.cfg.anchor_loss_ms,
            };
            let silent = now.saturating_sub(n.last_seen_ms) > timeout;
            let missing = holding.get(&n.id).is_some_and(|c| *c > 0)
                && n.missed_since_ms
                    .is_some_and(|m| now.saturating_sub(m) > timeout);
            if silent || missing {
                tracing::info!(node = %n.id, "declared lost");
                self.mark_lost(&n.id)?;
                rep.lost_nodes.push(n.id);
            }
        }
        Ok(())
    }

    // ---- Repair ----------------------------------------------------------------------------------

    async fn repairs(&self, cur: u64, rep: &mut TickReport) -> Result<()> {
        let mut todo = Vec::new();
        for seg in self.live_segments()? {
            let rows = self.piece_rows(&seg.id)?;
            let mut ph = Vec::new();
            for (idx, node, st) in &rows {
                let on_anchor = match node {
                    Some(n) => self.node(n)?.is_some_and(|r| r.kind == NodeKind::Anchor),
                    None => false,
                };
                ph.push(PieceHealth {
                    index: *idx,
                    state: st.piece_state(),
                    on_anchor,
                });
            }
            let plan = plan_repair(seg.state.code, &ph, &RepairParams::for_code(seg.state.code));
            match plan.report.health {
                Health::Healthy => continue,
                Health::Unrecoverable => {
                    rep.unrecoverable.push(seg.blind);
                    continue;
                }
                Health::RepairDue | Health::Critical => {}
            }
            if seg.last_repair_epoch == cur as i64 {
                continue;
            }
            todo.push((seg, rows, plan));
        }
        // Critical segments first (D3: only k left).
        todo.sort_by_key(|t| !t.2.urgent);
        for (seg, rows, plan) in todo {
            match self.repair_one(cur, &seg, &rows, &plan).await {
                Ok(true) => rep.repaired.push(seg.blind),
                Ok(false) => rep.repair_waiting.push(seg.blind),
                Err(e) => rep.errors.push(format!("repair of {}: {e}", seg.blind)),
            }
        }
        Ok(())
    }

    /// Collect `k` pieces (anchors directly, light nodes through their next poll), rebuild,
    /// check against the member-signed hash, recut the missing indices and place them in the
    /// current epoch. The coordinator acts as the repairer and countersigns its own recut.
    async fn repair_one(
        &self,
        cur: u64,
        seg: &SegRow,
        rows: &[(u16, Option<String>, SlotState)],
        plan: &haystash_pieces::repair::RepairPlan,
    ) -> Result<bool> {
        let k = seg.state.code.k as usize;
        let mut order: Vec<u16> = plan.sources.clone();
        for (i, _, st) in rows {
            if st.piece_state().is_healthy() && !order.contains(i) {
                order.push(*i);
            }
        }
        let mut got: Vec<(u16, Vec<u8>)> = Vec::new();
        for i in order {
            if got.len() >= k {
                break;
            }
            let Some(desc) = seg.descriptor(i) else {
                continue;
            };
            if let Some(b) = self.get_cache(&seg.blind, i) {
                if desc.matches(&b) {
                    got.push((i, b));
                    continue;
                }
            }
            let Some(node) = rows.iter().find(|r| r.0 == i).and_then(|r| r.1.clone()) else {
                continue;
            };
            let Some(row) = self.node(&node)? else {
                continue;
            };
            if row.lost() {
                continue;
            }
            match (row.kind, &row.url) {
                (NodeKind::Anchor, Some(url)) => {
                    if let Ok(b) = AnchorClient::with_http(url, self.inner.http.clone())
                        .get_piece(&seg.blind, i)
                        .await
                    {
                        if desc.matches(&b) {
                            got.push((i, b));
                        }
                    }
                }
                (NodeKind::Light, _) => self.request_fetch(&seg.blind, i, &row.id)?,
                _ => {}
            }
        }
        if got.len() < k {
            return Ok(false);
        }
        let refs: Vec<(u16, &[u8])> = got.iter().map(|(i, b)| (*i, b.as_slice())).collect();
        let rebuilt = rebuild(&seg.state.layout(), &refs)?;
        let key = &self.inner.key;
        let (claim, cut) = make_recut(
            key,
            &seg.state,
            &rebuilt.segment,
            seg.state.code,
            plan.rebuild.clone(),
            cur,
        )?;
        let signed = countersign_recut(key, &claim, &self.inner.vk, &seg.state)?;
        let recut = open_recut(&signed, &self.inner.vk, &self.inner.vk, &seg.state)?;
        let mut lists = BTreeMap::new();
        for step in &seg.state.history {
            lists.insert(step.epoch, self.list_and_beacon(step.epoch)?);
        }
        let holders = locate(&seg.state, &seg.req, &self.inner.cfg.spread, &lists)?;
        let (list, beacon) = self.list_and_beacon(cur)?;
        let placement = place_repair(
            plan,
            &holders,
            &list,
            &beacon,
            &seg.req,
            &self.inner.cfg.spread,
            seg.state.code.n,
        );
        let mut state = seg.state.clone();
        state.apply(&recut)?;
        {
            let db = self.db();
            db.execute(
                "INSERT OR REPLACE INTO recuts (segment, seq, signed) VALUES (?1, ?2, ?3)",
                params![
                    seg.id.to_b64(),
                    recut.seq as i64,
                    serde_json::to_string(&signed)?
                ],
            )?;
            db.execute(
                "UPDATE segments SET state = ?2, last_repair_epoch = ?3 WHERE id = ?1",
                params![seg.id.to_b64(), serde_json::to_string(&state)?, cur as i64],
            )?;
        }
        for &i in &plan.rebuild {
            self.set_piece(&seg.id, i, None, SlotState::Unplaced)?;
        }
        let jobs = placement
            .assignments
            .iter()
            .filter_map(|a| {
                list.get(&a.node)
                    .map(|e| (a.index, e.clone(), cut.pieces[a.index as usize].clone()))
            })
            .collect();
        let updated = self
            .seg_by_id(&seg.id)?
            .ok_or_else(|| Error::Internal("segment vanished".into()))?;
        self.distribute(&updated, cur, Some(claim_hash(&signed.recut)), jobs)
            .await?;
        self.add_traffic(cur, &seg.space_key(), "repair", seg.state.size)?;
        for i in 0..seg.state.code.n {
            let _ = std::fs::remove_file(self.path_cache(&seg.blind, i));
        }
        let db = self.db();
        db.execute(
            "DELETE FROM cache WHERE blind = ?1",
            params![seg.blind.to_b64()],
        )?;
        db.execute(
            "DELETE FROM fetches WHERE blind = ?1",
            params![seg.blind.to_b64()],
        )?;
        Ok(true)
    }

    /// The signed recuts applied to a segment so far.
    pub fn recuts(&self, blind: &H32) -> Result<Vec<haystash_pieces::recut::SignedRecut>> {
        let seg = self.seg_by_blind(blind)?;
        let db = self.db();
        let mut st = db.prepare("SELECT signed FROM recuts WHERE segment = ?1 ORDER BY seq")?;
        let v = st
            .query_map(params![seg.id.to_b64()], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        v.iter()
            .map(|s| serde_json::from_str(s).map_err(Error::from))
            .collect()
    }

    fn cleanup(&self, cur: u64) -> Result<()> {
        let old: Vec<(String, i64)> = {
            let db = self.db();
            let mut st = db.prepare("SELECT blind, idx FROM cache WHERE epoch + 1 < ?1")?;
            let v = st
                .query_map(params![cur as i64], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            v
        };
        for (b, i) in old {
            if let Ok(b) = h(&b) {
                let _ = std::fs::remove_file(self.path_cache(&b, i as u16));
            }
        }
        let db = self.db();
        db.execute(
            "DELETE FROM cache WHERE epoch + 1 < ?1",
            params![cur as i64],
        )?;
        db.execute(
            "DELETE FROM fetches WHERE epoch + 1 < ?1",
            params![cur as i64],
        )?;
        Ok(())
    }

    // ---- Metering and settlement ----------------------------------------------------------------

    /// The week's tier prices: one market round per tier for this region (posted mode until
    /// the market is deep, D7), run once a week and kept.
    fn tier_prices(&self, e: u64, info: &EpochInfo) -> Result<TierPrices> {
        let week = info.start.0 / (7 * DAY_MS / 1000);
        let prev: Option<PriceState> = meta_get(&self.db(), "prices")?
            .map(|s| serde_json::from_str(&s))
            .transpose()?;
        if let Some(p) = &prev {
            if p.week == week {
                return Ok(p.prices.clone());
            }
        }
        let cfg = &self.inner.cfg;
        let region = Region::new(&cfg.region);
        let mut anchor_cap: BTreeMap<String, u64> = BTreeMap::new();
        let mut light_cap: BTreeMap<String, u64> = BTreeMap::new();
        for n in self.all_nodes()?.into_iter().filter(|n| !n.lost()) {
            let m = if n.kind == NodeKind::Light {
                &mut light_cap
            } else {
                &mut anchor_cap
            };
            // Capacity is the node's own word (see SECURITY-REVIEW.md); never overflow on it.
            let e = m.entry(n.group.clone()).or_default();
            *e = e.saturating_add(n.record.capacity);
        }
        let held: i64 = self.db().query_row(
            "SELECT COUNT(*) FROM pieces WHERE state IN ('ok','offline','pending')",
            [],
            |r| r.get(0),
        )?;
        let piece_bytes: u64 = self
            .live_segments()?
            .first()
            .map(|s| s.state.piece_size)
            .unwrap_or(0);
        let demand = gb(held as u64 * piece_bytes);
        let seed = self.list_and_beacon(e).map(|x| x.1 .0).unwrap_or([0u8; 32]);
        let market = self.inner.ledger.lock().unwrap().params().market.clone();
        let mut prices = Vec::new();
        let mut outcomes = Vec::new();
        for tier in Tier::ALL {
            let band = cfg.bands.get(tier);
            let mut asks: Vec<Ask> = anchor_cap
                .iter()
                .map(|(g, c)| Ask {
                    operator: OperatorId::new(g),
                    group: GroupId::new(g),
                    capacity: gb(*c),
                    price: cfg.bands.anchor_ask,
                    light: false,
                    quality: Bps(Bps::WHOLE),
                })
                .collect();
            if tier == Tier::Cold {
                asks.extend(light_cap.iter().map(|(p, c)| Ask {
                    operator: OperatorId::new(format!("light:{p}")),
                    group: GroupId::new(p),
                    capacity: gb(*c),
                    price: Usd::ZERO,
                    light: true,
                    quality: Bps(Bps::WHOLE),
                }));
            }
            let last = prev.as_ref().and_then(|p| p.prices.get(&region, tier).ok());
            let last_out = prev
                .as_ref()
                .and_then(|p| p.outcomes.iter().find(|o| o.tier == tier));
            let round = MarketRound {
                region: region.clone(),
                tier,
                week,
                seed,
                band,
                last_price: last.filter(|p| p.0 > 0),
                asks,
                bids: vec![Bid {
                    coordinator: CoordinatorId::new(&cfg.coordinator_id),
                    quantity: demand,
                    max_price: band.ceiling,
                }],
                last_week_used: last_out.map(|o| o.demand).unwrap_or_default(),
                last_week_accepted: last_out.map(|o| o.accepted_total()).unwrap_or_default(),
            };
            let price = match run_round(&round, &market) {
                Ok(o) => {
                    let p = o.price;
                    outcomes.push(o);
                    p
                }
                Err(err) => {
                    tracing::warn!(%tier, "market round failed, using the floor: {err}");
                    band.floor
                }
            };
            prices.push(TierPrice {
                region: region.clone(),
                tier,
                price,
            });
        }
        let prices = TierPrices::new(prices)?;
        meta_set(
            &self.db(),
            "prices",
            &serde_json::to_string(&PriceState {
                week,
                prices: prices.clone(),
                outcomes,
            })?,
        )?;
        Ok(prices)
    }

    /// File the epoch's usage, work and audits, settle it, keep the report, book it.
    fn settle_epoch(&self, e: u64) -> Result<()> {
        let cfg = &self.inner.cfg;
        let start_ms = self.epoch_start_ms(e);
        let ms = cfg.epoch_ms;
        let info = EpochInfo {
            id: e,
            start: Timestamp(start_ms / 1000),
            end: Timestamp((start_ms + ms) / 1000),
        };
        let region = Region::new(&cfg.region);
        let coord = CoordinatorId::new(&cfg.coordinator_id);
        let nodes: HashMap<String, _> = self
            .all_nodes()?
            .into_iter()
            .map(|n| (n.id.clone(), n))
            .collect();
        let mut usage: BTreeMap<String, UsageRecord> = BTreeMap::new();
        let mut work: BTreeMap<(Holder, Tier), Qty> = BTreeMap::new();
        let created: HashMap<String, i64> = {
            let db = self.db();
            let mut st = db.prepare("SELECT id, created_epoch FROM segments WHERE deleted = 0")?;
            let v = st
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<HashMap<String, i64>>>()?;
            v
        };
        let add = |q: &mut Qty, v: Qty| -> Result<()> {
            *q = q.checked_add(v)?;
            Ok(())
        };
        for seg in self.live_segments()? {
            if created.get(&seg.id.to_b64()).is_some_and(|c| *c as u64 > e) {
                continue;
            }
            let key = seg.space_key();
            let u = usage.entry(key.clone()).or_insert_with(|| UsageRecord {
                epoch: e,
                coordinator: coord.clone(),
                platform: PlatformId::new(&seg.platform),
                space: SpaceId::new(&key),
                region: region.clone(),
                space_months: months(ms),
                stored_gb_months: Qty::ZERO,
                hot_gb_months: Qty::ZERO,
                cold_gb_months: Qty::ZERO,
                relay_gb: Qty::ZERO,
                repair_gb: Qty::ZERO,
            });
            add(&mut u.stored_gb_months, gb_months(seg.state.size, ms))?;
            for (_, node, st) in self.piece_rows(&seg.id)? {
                if !matches!(st, SlotState::Ok | SlotState::Offline) {
                    continue;
                }
                let Some(n) = node.and_then(|n| nodes.get(&n)) else {
                    continue;
                };
                let q = gb_months(seg.state.piece_size, ms);
                add(&mut u.cold_gb_months, q)?;
                let holder = match n.kind {
                    NodeKind::Light => Holder::LightNode {
                        platform: PlatformId::new(&n.group),
                        node: NodeId::new(&n.id),
                        site: SpaceId::new(format!(
                            "site:{}",
                            n.record.site.clone().unwrap_or_default()
                        )),
                    },
                    _ => Holder::Operator(OperatorId::new(&n.group)),
                };
                add(work.entry((holder, Tier::Cold)).or_default(), q)?;
            }
        }
        let traffic: Vec<(String, String, i64)> = {
            let db = self.db();
            let mut st = db.prepare("SELECT space, kind, bytes FROM traffic WHERE epoch = ?1")?;
            let v = st
                .query_map(params![e as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            v
        };
        for (space, kind, bytes) in traffic {
            let Some(u) = usage.get_mut(&space) else {
                continue;
            };
            let q = gb(bytes as u64);
            let tier = if kind == "relay" {
                add(&mut u.relay_gb, q)?;
                Tier::Relay
            } else {
                add(&mut u.repair_gb, q)?;
                Tier::Repair
            };
            add(
                work.entry((Holder::Operator(OperatorId::new(&cfg.coordinator_id)), tier))
                    .or_default(),
                q,
            )?;
        }
        let (pass, fail, _, _) = self.audit_counts(e)?;
        let audits = if pass + fail > 0 {
            vec![AuditRecord {
                epoch: e,
                auditor: PartyId::Coordinator(coord.clone()),
                audits: pass + fail,
            }]
        } else {
            vec![]
        };
        let input = SettlementInput {
            epoch: info,
            usage: usage.into_values().collect(),
            work: work
                .into_iter()
                .map(|((holder, tier), units)| WorkRecord {
                    epoch: e,
                    holder,
                    region: region.clone(),
                    tier,
                    units,
                })
                .collect(),
            audits,
        };
        let prices = self.tier_prices(e, &info)?;
        let platforms: Vec<String> = {
            let db = self.db();
            let mut st = db.prepare("SELECT id FROM groups WHERE kind = 'platform'")?;
            let v = st
                .query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<String>>>()?;
            v
        };
        let terms: BTreeMap<PlatformId, PlatformTerms> = platforms
            .iter()
            .map(|p| {
                let id = PlatformId::new(p);
                let list = self.inner.book.list_for(&id, info.start).clone();
                (
                    id,
                    PlatformTerms {
                        list,
                        surplus: SurplusPreference::CarryForward,
                    },
                )
            })
            .collect();
        // Book on a copy first, store the record (the ledger is rebuilt from these records
        // on open), then make the booked copy current.
        let mut booked = self.inner.ledger.lock().unwrap().clone();
        let params = booked.params().settlement.clone();
        let report = settle(&input, &terms, &prices, &params)?;
        report.verify_integrity()?;
        booked.apply_settlement(&report, info.end)?;
        let rec = SettlementRecord {
            epoch: e,
            input,
            terms,
            prices,
            report,
        };
        self.db().execute(
            "INSERT OR REPLACE INTO settlements (epoch, record) VALUES (?1, ?2)",
            params![e as i64, serde_json::to_string(&rec)?],
        )?;
        *self.inner.ledger.lock().unwrap() = booked;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metering_units() {
        // One GB held for a whole 30-day month is one GB-month.
        assert_eq!(gb_months(1_000_000_000, MONTH_MS), Qty::units(1));
        assert_eq!(gb_months(500_000_000, MONTH_MS / 2), Qty::milli(250));
        assert_eq!(months(MONTH_MS), Qty::units(1));
        assert_eq!(months(DAY_MS), Qty(33_333));
        assert_eq!(gb(2_000_000_000), Qty::units(2));
    }
}
