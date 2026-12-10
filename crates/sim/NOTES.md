# haystash-sim: notes

The simulator answers "is loss really practically impossible, and when is it not". It has two
halves: exact math that reproduces design 01 §6, and an event simulation that runs the real
placement and repair rules from `haystash-pieces` on a small network over a few months.
Design references ("design 01 §6", "D3") are section labels of the network's design; its public
summary is `docs/network/DURABILITY.md`.

```
haystash-sim tables                  # §6 recomputed, markdown
haystash-sim list                    # scenarios
haystash-sim run bad-release --seed 7 --nodes 600 --segments 500
haystash-sim report > report.md      # every scenario, seed 1, default sizes
```

Default sizes (300 light nodes, 30 anchors, 300 segments, 180 days) take about 3 seconds a
run; scenarios with two or three runs take that per run, and `report` (17 runs) about a minute.
Almost all of it is placement: the real rule ranks every node with sha256 for every piece. A
release build is not much faster, because dependencies are already optimised in the dev profile.
Run time grows with nodes × segments. `REPORT.md` in this
directory is the output of `haystash-sim report` at the commit it was made with.

## The model

- **One cell, one region, one epoch a day.** Light nodes are split evenly over platforms and
  grouped into customer sites of 1–3 PCs; each site sits on one residential internet provider
  (8 by default). Anchors are split over operators and sit on 4 datacenter providers.
  Release slots are computed by the real `registry::release_slot` (15 slots, D3).
- **Placement** is `haystash_pieces::placement::place` with the default `SpreadParams` and
  `FillEvenly`, against a `NodeList` built each epoch from every joined node not declared
  lost. A segment never goes to its own space's site. Capacity is counted in pieces (a light
  node takes 1,250, an anchor effectively unlimited); a node at capacity is listed `Full`.
- **Repair** is `repair::plan_repair` with the trigger (22) and `repair::place_repair` with
  every other holder fixed (sticky). A due repair runs one epoch later (urgent ones at once),
  if at least 10 pieces really answer that epoch; otherwise it waits. Sources are the
  planner's choice (reachable, anchors first), topped up with any other piece that answers.
- **Under-spread** is `placement::check_caps` on the segment's holders after every placement
  or repair, plus any unplaced piece. "Time under-spread" is the share of segment-days in that
  state.
- **Permanent loss.** "c a month" is read as the share of nodes gone after 30 days: each day a
  node dies with `1 − (1 − c)^(1/30)`. Defaults: light 10% a month, anchors 1% a month. A churned
  light node is replaced by a new empty one at the same site (new id, new release slot), so
  the network keeps its size. A platform exit or group loss is not replaced.
- **Temporary absence.** A present node goes away with a daily rate for a random number of
  days (light: 1/60 a day for 1–6 days by default; office PCs 1/120 for 2–14 days; anchors
  1/2000 for one day). Absences can chain.
- **Loss declaration.** A node unseen for 7 epochs (light) or 1 epoch (anchor) is declared
  lost and all its pieces become "lost, awaiting repair". Until then a dead node's pieces count
  as healthy (`Offline`) to the coordinator, as in the real system. A declared node that comes
  back rejoins empty. "False declarations" counts nodes declared while still alive.
- **Bad release** wipes the data on every node (light and anchor) in slots `0..m` at once; the
  nodes stay up and the first epoch they are seen, the audit catches it and their old pieces are
  declared lost.
- **Instant availability** is sampled once a day: each existing piece whose holder is present
  answers with the holder's online share (light: scenario value; anchor 0.99). A segment is
  available if 10 answer.
- **Turnover.** 30% of segments a month are retired and replaced by new ones (snapshots replace
  segments, §6.5). Retired segments are not counted as lost.
- **A segment is lost** when fewer than 10 of its pieces still exist anywhere, whatever the
  coordinator believes. It is counted once and stops being tracked. "Fell to exactly 10" counts
  segments that were one loss away.
- **Traffic.** Light-node figures are per node and scaled to a node holding 500 MB, so they
  compare with §6.5 whatever the simulated size. The repairer (a random anchor) downloads 10
  pieces and uploads what it rebuilt. Audit traffic is the design's constant (0.14 MB a day);
  registry and keepalive traffic are not modelled.
- **Determinism.** One xoshiro256** generator seeded from the config; the beacon is a hash of
  seed and epoch. The same `Config` gives the same `Outcome`.

## Not modelled

- More than one cell or region, home cells, cell rebalancing, residency.
- The hot tier and member devices. "Lost" here means lost **from the cold tier**; a member's
  full copy or the hot tier would usually still restore it (D2, D3).
- Real time inside an epoch: transfer times, the 50 MB a day light-node traffic cap, mains power
  and unmetered-network rules, weekends and nights (only multi-day absences and the online
  share are modelled), repair collecting pieces over hours.
- Graceful leave (draining), audit sampling (a wiped node is caught at its first seen epoch;
  real audits check about 4 pieces a node an epoch), cheating nodes, slashing, recuts and
  manifests (placement is replayed directly, not through signed claims).
- Disk pressure: at default sizes no light node comes near its 1,250 pieces, so the "light nodes
  cover their own customers' data and no more" limit (§6.5) is not exercised.
- Rare-event probabilities. A run has a few hundred segments; per-segment risks of 1e-15 can
  only come from the exact math, and the simulation shows how the rules behave around them.

## Where the simulation or the recomputed math disagrees with the design

1. **§6.1, §6.3, §6.4 and the D3 figure (5.8e-15) reproduce exactly**, to the precision printed.
2. **§6.2, p = 0.05, trigger 22:** the design prints 3.3e-13; the exact value is 3.245e-13, so
   3.2e-13. Immaterial.
3. **§6.2, monthly churn to p.** The design turns c a month into p for a 9-day window as
   `c · 9/30`. If "30% a month" means 30% of nodes are gone after a month, p is
   `1 − 0.7^(9/30)` = 10.1%, not 9%, and the worst case at trigger 22 is about **16 lost segments
   a year per 1e8, not about 3**. At 10% the difference is small (2e-6 instead of 1e-6). The
   conclusion (30% a month is not fine) is unchanged and stronger.
4. **§6.5 audits:** 4 × 8 × 4.3 KB is 0.14 MB, printed as 0.15. Immaterial.
5. **Bad release, stop at 6 slots (§6.4).** Six slots of at most 3 pieces hold 18 pieces. From a
   full segment that leaves 12, so the stop is a guarantee there, and the simulation confirms it
   (no loss when the release hits a freshly placed network). But a segment waiting just above
   the trigger has 23 pieces and can be left with 5. With churn running first, the default
   `bad-release` run lost 1 segment with the stop at 6 (and 238 of 610 without a stop,
   10 slots). A **stop at 4 slots** (12 pieces at most, leaving 11 of 23) is a guarantee at the
   trigger, and lost nothing. Rule of thumb: stop at `floor((trigger + 1 − k) / slot cap)` slots.
6. **Release slots: 10 or 15.** §5.5 and the §6.4 text say 10 slots; D3 and `haystash-pieces`
   use 15. With 10 slots and a cap of 3, every slot holds exactly 3 pieces of every segment, so
   6 slots always take 18. With 15 slots there is slack, and the simulator uses 15.
7. **Two groups at the trigger with churn running.** The design's 0.5% residual risk is for
   p = 0.01. Nobody declares the two groups lost until the 7-day timeout, and at the design's own
   10% a month churn the wait gives p of about 2.5–3% on the remaining light pieces. The
   simulation lost 8 of 300 such segments (2.7%). Repairing "urgently" needs the coordinator to
   **know** a group is gone (a platform exit is announced; a mass disappearance on one platform
   is visible within a day), not to wait for the per-node timeout.
8. **One platform, one operator (§5.5).** With both caps unmeetable, `FillEvenly` splits pieces
   about 15/15, so light nodes hold about 47% of pieces, not at most 20%. The design's "anchors
   carry at least 80%" holds only once anchor operators are plentiful. One platform-wide event
   then takes up to 15 pieces of every segment. In the default run the segments survived it
   (closest call 14 of 30), because turnover and repair keep most segments near 30; at the
   trigger a segment could keep as few as 8. This is the under-spread the safety copy covers.
9. **Repair traffic is lower than §6.5's steady state, and its load falls on anchors.** The
   design says repair moves about 2.25 × c × stored a month. The simulation measures about 0.05×
   at 10% churn with 30% turnover, and 0.12× without turnover, for two reasons: segments retired
   by turnover are often never repaired (lazy repair needs 8 losses first), and a 6-month run
   from a fresh network has not reached steady state. Separately, the planner takes sources
   from anchors first, so a light node serves about 0.2–0.4 MB a day as a source, not the 2.1 in
   §6.5; anchors carry that load instead.
10. **False loss declarations.** The 24-hour anchor timeout turns any operator outage of a day
    or more into a rebuild of every piece that operator holds (`operator-outage`). Office PCs
    away on holiday for more than 7 days are declared lost and their pieces rebuilt for nothing
    (`office-pcs`: 265 false declarations among 300 PCs in 180 days). Neither loses data; both
    cost repair traffic.

## Not to trust yet

- The absence and churn rates are guesses; D3 says the real churn figure must be measured on
  real PCs. Every scenario takes them as parameters.
- Small networks: with 300 light nodes, five platforms have 60 nodes each, so the spread rule is
  only just satisfiable and a single seed can be lucky or unlucky. Use several seeds and larger
  sizes (release build) before quoting a number as a rate.
- Prototype, local only, not audited.
