//! Event simulation of the cold tier (design 01 §5.4–§5.7, §6, §7.2).
//!
//! One cell of nodes, one epoch a day. Segments are placed with the real
//! [`haystash_pieces::placement::place`], repaired with the real
//! [`haystash_pieces::repair::plan_repair`] and [`haystash_pieces::repair::place_repair`], and
//! checked against the spread rule with [`haystash_pieces::placement::check_caps`]. Everything
//! random comes from one seeded generator, so a run is a function of its [`Config`].
//!
//! Each epoch, in order: scheduled events; permanent losses and temporary absences; who is
//! seen; wiped nodes caught by audit; loss declarations after the timeout; turnover; true loss
//! check; repair; spread bookkeeping; an instant-availability sample.

use crate::rng::Rng;
use haystash_pieces::coding::Code;
use haystash_pieces::hash::{dhash, H32};
use haystash_pieces::placement::{check_caps, place, PlacementRequest, SpreadParams};
use haystash_pieces::registry::{release_slot, ListEntry, NodeKind, NodeList, NodeStatus};
use haystash_pieces::repair::{place_repair, plan_repair, Health, PieceHealth, RepairParams};
use haystash_pieces::PieceState;
use std::collections::HashMap;
use std::rc::Rc;

/// A light node's disk offer (design §5.8).
pub const LIGHT_HOLD_MB: f64 = 500.0;
/// Audit traffic per light node a day (design §6.5: 4 challenges × 8 blocks × 4.3 KB).
pub const AUDIT_MB_DAY: f64 = 4.0 * 8.0 * 4.3 / 1000.0;

/// Something that happens to many nodes at once.
#[derive(Clone, Debug, PartialEq)]
pub enum Event {
    /// Every light node of this platform uninstalls for good.
    PlatformExit { platform: usize },
    /// Every node vouched for by these groups (platform or operator names) is gone for good.
    GroupLoss { groups: Vec<String> },
    /// A bad release reaches release slots `0..slots` and destroys the data on those nodes.
    /// The nodes stay up; their next audit catches it.
    BadRelease { slots: u16 },
    /// Every anchor of this operator is unreachable for `days` epochs.
    OperatorOutage { operator: usize, days: u64 },
    /// Every node on this internet provider is unreachable for `days` epochs.
    IspOutage { isp: String, days: u64 },
    /// Test setup: every live segment is brought down to `keep` existing pieces by declaring
    /// pieces lost, never touching pieces held by `spare_groups`. Models segments that have
    /// drifted down to just above the repair trigger.
    DropTo {
        keep: u16,
        spare_groups: Vec<String>,
    },
}

/// Everything a run depends on.
#[derive(Clone, Debug)]
pub struct Config {
    pub seed: u64,
    pub days: u64,
    pub segments: usize,
    pub code: Code,
    pub trigger: u16,
    pub spread: SpreadParams,

    pub light_nodes: usize,
    pub anchors: usize,
    /// Light nodes are split evenly over this many platforms.
    pub platforms: usize,
    /// Anchors are split evenly over this many operators.
    pub operators: usize,
    pub residential_isps: usize,
    pub datacenter_isps: usize,
    /// Light nodes per customer site, uniform in this range.
    pub pcs_per_site: (u64, u64),

    /// Share of time a present light node is online (instant availability).
    pub light_online: f64,
    pub anchor_online: f64,
    /// Permanent loss, share of nodes gone after a month.
    pub light_churn_month: f64,
    pub anchor_loss_month: f64,
    /// Chance a day that a present node goes away (holidays, closures, repairs), and for how
    /// many days (uniform in the range).
    pub light_away_rate: f64,
    pub light_away_days: (u64, u64),
    pub anchor_away_rate: f64,
    pub anchor_away_days: (u64, u64),
    /// Epochs unseen before a node is declared lost (7 days light, 24 hours anchor).
    pub light_timeout: u64,
    pub anchor_timeout: u64,
    /// Epochs between a segment becoming due and its repair (urgent ones go at once).
    pub repair_delay: u64,
    /// Share of segments replaced by new ones a month (snapshots replace segments).
    pub turnover_month: f64,
    /// A churned light node is replaced by a new one at the same site.
    pub replace_churned: bool,
    /// Pieces a light node or an anchor can hold.
    pub light_capacity: u32,
    pub anchor_capacity: u32,

    pub events: Vec<(u64, Event)>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            seed: 1,
            days: 180,
            segments: 300,
            code: Code::DEFAULT,
            trigger: RepairParams::default().trigger,
            spread: SpreadParams::default(),
            light_nodes: 300,
            anchors: 30,
            platforms: 5,
            operators: 3,
            residential_isps: 8,
            datacenter_isps: 4,
            pcs_per_site: (1, 3),
            light_online: 0.5,
            anchor_online: 0.99,
            light_churn_month: 0.10,
            anchor_loss_month: 0.01,
            light_away_rate: 1.0 / 60.0,
            light_away_days: (1, 6),
            anchor_away_rate: 1.0 / 2000.0,
            anchor_away_days: (1, 1),
            light_timeout: 7,
            anchor_timeout: 1,
            repair_delay: 1,
            turnover_month: 0.30,
            replace_churned: true,
            light_capacity: 1250,
            anchor_capacity: 1_000_000,
            events: vec![],
        }
    }
}

#[derive(Clone, Debug)]
struct Node {
    id: String,
    kind: NodeKind,
    group: String,
    isp: String,
    site: Option<String>,
    slot: u16,
    joined: u64,
    alive: bool,
    away_until: u64,
    last_seen: u64,
    declared: bool,
    /// Bumped when a bad release wipes the node's data.
    gen: u32,
    wipe_pending: bool,
    /// Pieces assigned to this node (whether or not the data still exists).
    held: u32,
}

/// What one piece index of a segment is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Piece {
    Unplaced,
    Stored {
        node: u32,
        gen: u32,
    },
    /// Declared lost or caught by audit; waiting for repair.
    Declared,
}

#[derive(Clone, Debug)]
struct Segment {
    blind: H32,
    own_site: Option<String>,
    pieces: Vec<Piece>,
    due_since: Option<u64>,
    under_spread: bool,
}

/// Where a piece is, as an outside observer with full knowledge sees it. Every piece of every
/// live segment is in exactly one of these.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Census {
    /// Data exists and the holder is reachable this epoch.
    pub reachable: u64,
    /// Data exists, holder temporarily away.
    pub away: u64,
    /// Holder gone or wiped, not yet noticed (the coordinator still counts it healthy).
    pub gone_unnoticed: u64,
    /// Declared lost, waiting for repair.
    pub declared: u64,
    pub unplaced: u64,
}

impl Census {
    pub fn total(&self) -> u64 {
        self.reachable + self.away + self.gone_unnoticed + self.declared + self.unplaced
    }
}

/// Light-node traffic in MB a day, scaled to a node holding [`LIGHT_HOLD_MB`].
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct LightTraffic {
    pub placements: f64,
    pub repair_receive: f64,
    pub repair_source: f64,
    pub audits: f64,
}

impl LightTraffic {
    pub fn total(&self) -> f64 {
        self.placements + self.repair_receive + self.repair_source + self.audits
    }
}

/// The result of a run.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Outcome {
    pub days: u64,
    /// Segments that existed at any time (initial plus turnover).
    pub segments_total: u64,
    /// Segments whose existing pieces fell below k (lost from the cold tier).
    pub segments_lost: u64,
    /// Segments that ever had exactly k pieces left: one more loss away.
    pub segments_at_k: u64,
    /// Fewest existing pieces a still-recoverable segment had at an epoch boundary.
    pub min_pieces_survivor: u16,
    /// Share of segment-days whose placement broke a cap of the spread rule.
    pub under_spread_time: f64,
    /// Share of live segments under-spread at the end.
    pub under_spread_end: f64,
    /// Share of stored pieces held by light nodes (time average).
    pub light_piece_share: f64,
    pub repairs: u64,
    pub pieces_rebuilt: u64,
    /// Repairs postponed because fewer than k sources were reachable that epoch.
    pub repair_waits: u64,
    /// Repair transfers (k downloads plus the uploads) a month, as a share of stored pieces.
    pub repair_share_month: f64,
    /// Repair traffic at anchors a month (sources served, pieces received, and the rebuilds
    /// anchors do), as a multiple of what anchors hold.
    pub anchor_repair_share_month: f64,
    /// Most pieces of one live segment held by one "who vouches" group, at the end.
    pub max_group_pieces: u16,
    pub light_traffic: LightTraffic,
    /// Mean and worst daily share of segments with k pieces reachable at a random instant.
    pub availability_mean: f64,
    pub availability_min: f64,
    pub nodes_declared: u64,
    /// Declared lost while still alive (long absence, outage).
    pub false_declarations: u64,
}

pub struct Sim {
    pub cfg: Config,
    rng: Rng,
    nodes: Vec<Node>,
    index: HashMap<String, u32>,
    segs: Vec<Segment>,
    /// Lost or retired by turnover.
    done: Vec<bool>,
    sites: Vec<String>,
    epoch: u64,
    seen: Vec<bool>,
    list: Option<(u64, Rc<NodeList>)>,
    next_light: usize,
    out: Outcome,
    // Accumulators.
    seg_days: u64,
    seg_days_under: u64,
    light_held_sum: f64,
    all_held_sum: f64,
    anchor_held_sum: f64,
    light_node_days: f64,
    light_place_recv: u64,
    light_repair_recv: u64,
    light_repair_served: u64,
    anchor_repair_moves: u64,
    repair_moves: u64,
    avail_sum: f64,
    avail_days: u64,
    at_k: Vec<bool>,
}

fn day_rate(month: f64) -> f64 {
    if month <= 0.0 {
        0.0
    } else {
        1.0 - (1.0 - month.min(1.0)).powf(1.0 / 30.0)
    }
}

impl Sim {
    pub fn new(cfg: Config) -> Sim {
        let mut rng = Rng::new(cfg.seed);
        let mut nodes = Vec::new();
        let mut sites = Vec::new();
        let slots = cfg.spread.release_slots;
        // Anchors: operators round robin, datacenter providers round robin within an operator.
        for a in 0..cfg.anchors {
            let op = a % cfg.operators.max(1);
            let id = format!("A{a:04}");
            let isp = format!(
                "dc-{}",
                (op + a / cfg.operators.max(1)) % cfg.datacenter_isps.max(1)
            );
            nodes.push(Node::new(
                id,
                NodeKind::Anchor,
                format!("operator-{op}"),
                isp,
                None,
                slots,
            ));
        }
        // Light nodes: sites of 1-3 PCs; a site belongs to one platform and one provider.
        let mut made = 0;
        let mut site_no = 0;
        while made < cfg.light_nodes {
            let site = format!("site-{site_no:04}");
            let platform = site_no % cfg.platforms.max(1);
            let isp = format!("isp-{}", rng.below(cfg.residential_isps.max(1)));
            let pcs = rng.range(cfg.pcs_per_site.0, cfg.pcs_per_site.1) as usize;
            for _ in 0..pcs.min(cfg.light_nodes - made) {
                nodes.push(Node::new(
                    format!("L{made:05}"),
                    NodeKind::Light,
                    format!("platform-{platform}"),
                    isp.clone(),
                    Some(site.clone()),
                    slots,
                ));
                made += 1;
            }
            sites.push(site);
            site_no += 1;
        }
        let index = nodes
            .iter()
            .enumerate()
            .map(|(i, n)| (n.id.clone(), i as u32))
            .collect();
        let mut sim = Sim {
            seen: vec![true; nodes.len()],
            nodes,
            index,
            segs: vec![],
            done: vec![],
            sites,
            epoch: 0,
            list: None,
            next_light: made,
            rng,
            out: Outcome {
                min_pieces_survivor: u16::MAX,
                availability_min: 1.0,
                ..Outcome::default()
            },
            cfg,
            seg_days: 0,
            seg_days_under: 0,
            light_held_sum: 0.0,
            all_held_sum: 0.0,
            anchor_held_sum: 0.0,
            light_node_days: 0.0,
            light_place_recv: 0,
            light_repair_recv: 0,
            light_repair_served: 0,
            anchor_repair_moves: 0,
            repair_moves: 0,
            avail_sum: 0.0,
            avail_days: 0,
            at_k: vec![],
        };
        for _ in 0..sim.cfg.segments {
            sim.new_segment(false);
        }
        sim
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    fn beacon(&self) -> H32 {
        dhash(
            "haystash-sim-beacon:v1",
            &[&self.cfg.seed.to_be_bytes(), &self.epoch.to_be_bytes()],
        )
    }

    fn entry(&self, i: usize, status: NodeStatus) -> ListEntry {
        let n = &self.nodes[i];
        ListEntry {
            node: n.id.clone(),
            kind: n.kind,
            group: n.group.clone(),
            isp: n.isp.clone(),
            site: n.site.clone(),
            region: "eu".into(),
            release_slot: n.slot,
            capacity: 1,
            version: "1".into(),
            status,
            since_epoch: n.joined,
        }
    }

    fn capacity(&self, i: usize) -> u32 {
        match self.nodes[i].kind {
            NodeKind::Light => self.cfg.light_capacity,
            _ => self.cfg.anchor_capacity,
        }
    }

    /// This epoch's published node list: every joined node not declared lost. The coordinator
    /// cannot know about deaths it has not yet declared, so those nodes are still listed.
    fn node_list(&mut self) -> Rc<NodeList> {
        if let Some((e, l)) = &self.list {
            if *e == self.epoch {
                return Rc::clone(l);
            }
        }
        let entries: Vec<ListEntry> = (0..self.nodes.len())
            .filter(|&i| self.nodes[i].joined <= self.epoch && !self.nodes[i].declared)
            .map(|i| {
                let st = if self.nodes[i].held >= self.capacity(i) {
                    NodeStatus::Full
                } else {
                    NodeStatus::Active
                };
                self.entry(i, st)
            })
            .collect();
        let l = NodeList::new("cell-0", "eu", self.epoch, entries).expect("unique node ids");
        let l = Rc::new(l);
        self.list = Some((self.epoch, Rc::clone(&l)));
        l
    }

    fn request(&self, s: &Segment) -> PlacementRequest {
        PlacementRequest {
            blind: s.blind,
            piece_size: 1,
            own_site: s.own_site.clone(),
            region: Some("eu".into()),
            anchors_only: false,
            policy: Default::default(),
        }
    }

    fn exists(&self, p: Piece) -> bool {
        match p {
            Piece::Stored { node, gen } => {
                let n = &self.nodes[node as usize];
                n.alive && n.gen == gen
            }
            _ => false,
        }
    }

    fn holder_entries(&self, s: &Segment) -> Vec<Option<ListEntry>> {
        s.pieces
            .iter()
            .map(|p| match p {
                Piece::Stored { node, .. } => Some(self.entry(*node as usize, NodeStatus::Active)),
                _ => None,
            })
            .collect()
    }

    fn spread_broken(&self, s: &Segment) -> bool {
        let h: Vec<ListEntry> = self.holder_entries(s).into_iter().flatten().collect();
        let refs: Vec<&ListEntry> = h.iter().collect();
        !check_caps(&refs, &self.cfg.spread).is_empty() || s.pieces.contains(&Piece::Unplaced)
    }

    fn new_segment(&mut self, count_traffic: bool) {
        let blind = H32(self.rng.bytes32());
        let own_site = Some(self.sites[self.rng.below(self.sites.len())].clone());
        let mut seg = Segment {
            blind,
            own_site,
            pieces: vec![Piece::Unplaced; self.cfg.code.n as usize],
            due_since: None,
            under_spread: false,
        };
        let list = self.node_list();
        let all: Vec<u16> = (0..self.cfg.code.n).collect();
        let p = place(
            &list,
            &self.beacon(),
            &self.request(&seg),
            &self.cfg.spread,
            self.cfg.code.n,
            &[],
            &all,
        );
        for a in &p.assignments {
            let i = self.index[&a.node] as usize;
            seg.pieces[a.index as usize] = Piece::Stored {
                node: i as u32,
                gen: self.nodes[i].gen,
            };
            self.nodes[i].held += 1;
            if count_traffic && self.nodes[i].kind == NodeKind::Light {
                self.light_place_recv += 1;
            }
        }
        seg.under_spread = self.spread_broken(&seg);
        self.segs.push(seg);
        self.done.push(false);
        self.at_k.push(false);
        self.out.segments_total += 1;
    }

    fn release(&mut self, s: usize, idx: usize, to: Piece) {
        if let Piece::Stored { node, .. } = self.segs[s].pieces[idx] {
            self.nodes[node as usize].held -= 1;
        }
        self.segs[s].pieces[idx] = to;
    }

    /// Declare every piece held by node `i` lost (only stale-generation pieces if `stale_only`).
    fn declare_pieces(&mut self, i: usize, stale_only: bool) {
        let gen = self.nodes[i].gen;
        for s in 0..self.segs.len() {
            if self.done[s] {
                continue;
            }
            for idx in 0..self.segs[s].pieces.len() {
                if let Piece::Stored { node, gen: g } = self.segs[s].pieces[idx] {
                    if node as usize == i && (!stale_only || g != gen) {
                        self.release(s, idx, Piece::Declared);
                    }
                }
            }
        }
    }

    fn spawn_light(&mut self, like: usize) {
        let src = self.nodes[like].clone();
        let id = format!("L{:05}", self.next_light);
        self.next_light += 1;
        let mut n = Node::new(
            id.clone(),
            NodeKind::Light,
            src.group,
            src.isp,
            src.site,
            self.cfg.spread.release_slots,
        );
        n.joined = self.epoch + 1;
        n.last_seen = self.epoch + 1;
        self.index.insert(id, self.nodes.len() as u32);
        self.nodes.push(n);
        self.seen.push(false);
    }

    fn apply(&mut self, ev: &Event) {
        let e = self.epoch;
        match ev {
            Event::PlatformExit { platform } => {
                let g = format!("platform-{platform}");
                for n in self.nodes.iter_mut() {
                    if n.kind == NodeKind::Light && n.group == g {
                        n.alive = false;
                    }
                }
            }
            Event::GroupLoss { groups } => {
                for n in self.nodes.iter_mut() {
                    if groups.contains(&n.group) {
                        n.alive = false;
                    }
                }
            }
            Event::BadRelease { slots } => {
                for n in self.nodes.iter_mut() {
                    if n.alive && n.slot < *slots {
                        n.gen += 1;
                        n.wipe_pending = true;
                    }
                }
            }
            Event::OperatorOutage { operator, days } => {
                let g = format!("operator-{operator}");
                for n in self.nodes.iter_mut() {
                    if n.group == g {
                        n.away_until = n.away_until.max(e + days);
                    }
                }
            }
            Event::IspOutage { isp, days } => {
                for n in self.nodes.iter_mut() {
                    if &n.isp == isp {
                        n.away_until = n.away_until.max(e + days);
                    }
                }
            }
            Event::DropTo { keep, spare_groups } => {
                for s in 0..self.segs.len() {
                    if self.done[s] {
                        continue;
                    }
                    let mut have: Vec<usize> = (0..self.segs[s].pieces.len())
                        .filter(|&i| self.exists(self.segs[s].pieces[i]))
                        .collect();
                    let mut drop: Vec<usize> = have
                        .iter()
                        .copied()
                        .filter(|&i| match self.segs[s].pieces[i] {
                            Piece::Stored { node, .. } => {
                                !spare_groups.contains(&self.nodes[node as usize].group)
                            }
                            _ => false,
                        })
                        .collect();
                    self.rng.shuffle(&mut drop);
                    for i in drop {
                        if have.len() <= *keep as usize {
                            break;
                        }
                        self.release(s, i, Piece::Declared);
                        have.retain(|&x| x != i);
                    }
                }
            }
        }
    }

    /// Advance one epoch.
    pub fn step(&mut self) {
        let e = self.epoch;
        let evs: Vec<Event> = self
            .cfg
            .events
            .iter()
            .filter(|(at, _)| *at == e)
            .map(|(_, ev)| ev.clone())
            .collect();
        for ev in &evs {
            self.apply(ev);
        }

        // Permanent losses and temporary absences.
        let light_die = day_rate(self.cfg.light_churn_month);
        let anchor_die = day_rate(self.cfg.anchor_loss_month);
        for i in 0..self.nodes.len() {
            if !self.nodes[i].alive || self.nodes[i].joined > e {
                continue;
            }
            let light = self.nodes[i].kind == NodeKind::Light;
            if self.rng.chance(if light { light_die } else { anchor_die }) {
                self.nodes[i].alive = false;
                if light && self.cfg.replace_churned {
                    self.spawn_light(i);
                }
                continue;
            }
            let (rate, (lo, hi)) = if light {
                (self.cfg.light_away_rate, self.cfg.light_away_days)
            } else {
                (self.cfg.anchor_away_rate, self.cfg.anchor_away_days)
            };
            if self.nodes[i].away_until <= e && self.rng.chance(rate) {
                self.nodes[i].away_until = e + self.rng.range(lo, hi);
            }
        }

        // Who is seen; audits catch wiped nodes; declarations after the timeout.
        for i in 0..self.nodes.len() {
            let n = &self.nodes[i];
            let seen = n.alive && n.joined <= e && e >= n.away_until;
            self.seen[i] = seen;
            if seen {
                if self.nodes[i].declared {
                    // Back after being declared lost: rejoins empty.
                    self.nodes[i].declared = false;
                    self.nodes[i].joined = e + 1;
                }
                self.nodes[i].last_seen = e;
                if self.nodes[i].wipe_pending {
                    self.nodes[i].wipe_pending = false;
                    self.declare_pieces(i, true);
                }
            } else if !n.declared && n.joined <= e {
                let timeout = if n.kind == NodeKind::Light {
                    self.cfg.light_timeout
                } else {
                    self.cfg.anchor_timeout
                };
                if e - n.last_seen >= timeout {
                    self.nodes[i].declared = true;
                    self.out.nodes_declared += 1;
                    if self.nodes[i].alive {
                        self.out.false_declarations += 1;
                    }
                    self.declare_pieces(i, false);
                }
            }
        }

        // Turnover: new segments replace old ones.
        if e > 0 {
            let turn = day_rate(self.cfg.turnover_month);
            for s in 0..self.segs.len() {
                if !self.done[s] && self.rng.chance(turn) {
                    for idx in 0..self.segs[s].pieces.len() {
                        self.release(s, idx, Piece::Unplaced);
                    }
                    // Retired, not lost.
                    self.done[s] = true;
                    self.new_segment(true);
                }
            }
        }

        // True loss check.
        let k = self.cfg.code.k;
        for s in 0..self.segs.len() {
            if self.done[s] {
                continue;
            }
            let have = self.segs[s]
                .pieces
                .iter()
                .filter(|p| self.exists(**p))
                .count() as u16;
            if have < k {
                self.out.segments_lost += 1;
                self.done[s] = true;
                for idx in 0..self.segs[s].pieces.len() {
                    self.release(s, idx, Piece::Unplaced);
                }
                continue;
            }
            if have == k && !self.at_k[s] {
                self.at_k[s] = true;
                self.out.segments_at_k += 1;
            }
            self.out.min_pieces_survivor = self.out.min_pieces_survivor.min(have);
        }

        self.repair_all();

        // Spread, holdings and availability.
        let mut avail = 0u64;
        let mut live = 0u64;
        for s in 0..self.segs.len() {
            if self.done[s] {
                continue;
            }
            live += 1;
            if self.segs[s].under_spread {
                self.seg_days_under += 1;
            }
            let mut reach = 0u16;
            for p in self.segs[s].pieces.clone() {
                if let Piece::Stored { node, .. } = p {
                    if self.exists(p) && self.seen[node as usize] {
                        let q = if self.nodes[node as usize].kind == NodeKind::Light {
                            self.cfg.light_online
                        } else {
                            self.cfg.anchor_online
                        };
                        if self.rng.chance(q) {
                            reach += 1;
                        }
                    }
                }
            }
            if reach >= k {
                avail += 1;
            }
        }
        self.seg_days += live;
        if live > 0 {
            let a = avail as f64 / live as f64;
            self.avail_sum += a;
            self.avail_days += 1;
            self.out.availability_min = self.out.availability_min.min(a);
        }
        let (mut lh, mut ah, mut ln) = (0u64, 0u64, 0u64);
        for n in &self.nodes {
            if !n.alive || n.joined > e {
                continue;
            }
            if n.kind == NodeKind::Light {
                lh += n.held as u64;
                ln += 1;
            } else {
                ah += n.held as u64;
            }
        }
        self.light_held_sum += lh as f64;
        self.anchor_held_sum += ah as f64;
        self.all_held_sum += (lh + ah) as f64;
        self.light_node_days += ln as f64;
        self.epoch += 1;
    }

    fn repair_all(&mut self) {
        let e = self.epoch;
        let code = self.cfg.code;
        let params = RepairParams {
            trigger: self.cfg.trigger,
        };
        for s in 0..self.segs.len() {
            if self.done[s] {
                continue;
            }
            let ph: Vec<PieceHealth> = self.segs[s]
                .pieces
                .iter()
                .enumerate()
                .map(|(i, p)| {
                    let (state, on_anchor) = match *p {
                        Piece::Unplaced => (PieceState::Unplaced, false),
                        Piece::Declared => (PieceState::Lost, false),
                        Piece::Stored { node, .. } => (
                            if self.seen[node as usize] {
                                PieceState::Ok
                            } else {
                                PieceState::Offline
                            },
                            self.nodes[node as usize].kind == NodeKind::Anchor,
                        ),
                    };
                    PieceHealth {
                        index: i as u16,
                        state,
                        on_anchor,
                    }
                })
                .collect();
            let plan = plan_repair(code, &ph, &params);
            if plan.rebuild.is_empty() {
                self.segs[s].due_since = None;
                continue;
            }
            let since = *self.segs[s].due_since.get_or_insert(e);
            if plan.report.health != Health::Critical && e - since < self.cfg.repair_delay {
                continue;
            }
            // Sources: the planner's choice first, then any other piece that really answers.
            let sources: Vec<usize> = plan
                .sources
                .iter()
                .map(|&i| i as usize)
                .chain(0..code.n as usize)
                .filter(|&i| match self.segs[s].pieces[i] {
                    Piece::Stored { node, .. } => {
                        self.seen[node as usize] && self.exists(self.segs[s].pieces[i])
                    }
                    _ => false,
                })
                .collect();
            let mut uniq = Vec::new();
            for i in sources {
                if !uniq.contains(&i) {
                    uniq.push(i);
                }
            }
            if uniq.len() < code.k as usize {
                self.out.repair_waits += 1;
                continue;
            }
            uniq.truncate(code.k as usize);
            let list = self.node_list();
            let holders = self.holder_entries(&self.segs[s]);
            let req = self.request(&self.segs[s]);
            let p = place_repair(
                &plan,
                &holders,
                &list,
                &self.beacon(),
                &req,
                &self.cfg.spread,
                code.n,
            );
            for &i in &uniq {
                if let Piece::Stored { node, .. } = self.segs[s].pieces[i] {
                    match self.nodes[node as usize].kind {
                        NodeKind::Light => self.light_repair_served += 1,
                        _ => self.anchor_repair_moves += 1,
                    }
                }
            }
            let placed = p.assignments.len() as u64;
            for a in &p.assignments {
                let i = self.index[&a.node] as usize;
                let gen = self.nodes[i].gen;
                self.release(
                    s,
                    a.index as usize,
                    Piece::Stored {
                        node: i as u32,
                        gen,
                    },
                );
                self.nodes[i].held += 1;
                match self.nodes[i].kind {
                    NodeKind::Light => self.light_repair_recv += 1,
                    _ => self.anchor_repair_moves += 1,
                }
            }
            // The repairer (an anchor) downloads k and uploads what it rebuilt.
            self.anchor_repair_moves += code.k as u64 + placed;
            self.repair_moves += code.k as u64 + placed;
            self.out.repairs += 1;
            self.out.pieces_rebuilt += placed;
            self.segs[s].due_since = None;
            self.segs[s].under_spread = self.spread_broken(&self.segs[s]);
        }
    }

    /// Every piece of every live segment, by state. With [`Sim::check_conservation`] this is
    /// the "every piece is in exactly one state" invariant.
    pub fn census(&self) -> Census {
        let mut c = Census::default();
        for (s, seg) in self.segs.iter().enumerate() {
            if self.done[s] {
                continue;
            }
            for p in &seg.pieces {
                match *p {
                    Piece::Unplaced => c.unplaced += 1,
                    Piece::Declared => c.declared += 1,
                    Piece::Stored { node, .. } => {
                        if !self.exists(*p) {
                            c.gone_unnoticed += 1;
                        } else if self.seen[node as usize] {
                            c.reachable += 1;
                        } else {
                            c.away += 1;
                        }
                    }
                }
            }
        }
        c
    }

    pub fn live_segments(&self) -> u64 {
        self.done.iter().filter(|l| !**l).count() as u64
    }

    /// Pieces sum to n per live segment; each node's count equals the pieces naming it; no
    /// node holds two pieces of one segment; no declared node is named by a piece.
    pub fn check_conservation(&self) -> Result<(), String> {
        let c = self.census();
        let want = self.live_segments() * self.cfg.code.n as u64;
        if c.total() != want {
            return Err(format!("census {} != {}", c.total(), want));
        }
        let mut held = vec![0u32; self.nodes.len()];
        for (s, seg) in self.segs.iter().enumerate() {
            let mut on = std::collections::BTreeSet::new();
            for p in &seg.pieces {
                if let Piece::Stored { node, .. } = p {
                    if self.done[s] {
                        return Err(format!("retired segment {s} still names a holder"));
                    }
                    held[*node as usize] += 1;
                    if !on.insert(*node) {
                        return Err(format!("segment {s}: node {node} holds two pieces"));
                    }
                    if self.nodes[*node as usize].declared {
                        return Err(format!("segment {s}: declared node {node} holds a piece"));
                    }
                }
            }
        }
        for (i, n) in self.nodes.iter().enumerate() {
            if n.held != held[i] {
                return Err(format!("node {i}: held {} != {}", n.held, held[i]));
            }
        }
        Ok(())
    }

    /// Run to the end and summarise.
    pub fn run(mut self) -> Outcome {
        while self.epoch < self.cfg.days {
            self.step();
        }
        self.finish()
    }

    pub fn finish(mut self) -> Outcome {
        let days = self.epoch.max(1) as f64;
        let mut o = std::mem::take(&mut self.out);
        o.days = self.epoch;
        if o.min_pieces_survivor == u16::MAX {
            o.min_pieces_survivor = 0;
        }
        o.under_spread_time = ratio(self.seg_days_under as f64, self.seg_days as f64);
        let live: Vec<usize> = (0..self.segs.len()).filter(|&s| !self.done[s]).collect();
        o.under_spread_end = ratio(
            live.iter().filter(|&&s| self.segs[s].under_spread).count() as f64,
            live.len() as f64,
        );
        o.light_piece_share = ratio(self.light_held_sum, self.all_held_sum);
        // Per light node, scaled to one holding 500 MB.
        let per_light_held = ratio(self.light_held_sum, self.light_node_days);
        let scale = |moves: u64| -> f64 {
            let per_node_day = ratio(moves as f64, self.light_node_days);
            ratio(per_node_day, per_light_held) * LIGHT_HOLD_MB
        };
        o.light_traffic = LightTraffic {
            placements: scale(self.light_place_recv),
            repair_receive: scale(self.light_repair_recv),
            repair_source: scale(self.light_repair_served),
            audits: AUDIT_MB_DAY,
        };
        let stored_per_day = ratio(self.all_held_sum, days);
        o.repair_share_month = ratio(self.repair_moves as f64 * 30.0 / days, stored_per_day);
        o.anchor_repair_share_month = ratio(
            self.anchor_repair_moves as f64 * 30.0 / days,
            ratio(self.anchor_held_sum, days),
        );
        for &s in &live {
            let mut by: HashMap<&str, u16> = HashMap::new();
            for p in &self.segs[s].pieces {
                if let Piece::Stored { node, .. } = p {
                    *by.entry(self.nodes[*node as usize].group.as_str())
                        .or_default() += 1;
                }
            }
            let m = by.values().copied().max().unwrap_or(0);
            o.max_group_pieces = o.max_group_pieces.max(m);
        }
        o.availability_mean = ratio(self.avail_sum, self.avail_days as f64);
        o
    }
}

fn ratio(a: f64, b: f64) -> f64 {
    if b == 0.0 {
        0.0
    } else {
        a / b
    }
}

impl Node {
    fn new(
        id: String,
        kind: NodeKind,
        group: String,
        isp: String,
        site: Option<String>,
        slots: u16,
    ) -> Node {
        Node {
            slot: release_slot(&id, slots),
            id,
            kind,
            group,
            isp,
            site,
            joined: 0,
            alive: true,
            away_until: 0,
            last_seen: 0,
            declared: false,
            gen: 0,
            wipe_pending: false,
            held: 0,
        }
    }
}
