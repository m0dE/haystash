# Haystash Network: durability

*This page is for anyone asking "can data be lost?". It gives the arithmetic behind 10-of-30,
the spread rule, what the simulator found, where the design is thin, and what nobody knows yet.
How placement and repair work is in [PROTOCOL.md](PROTOCOL.md#11-placement-and-the-spread-rule).*

**Status: research prototype.** Every number here is either arithmetic on assumed rates or the
output of a simulator. **None is a measurement.** No storage node has run on a real customer PC,
and how often such PCs disappear for good has not been measured.

## First: the network is the backup, not the only copy

Every member device holds a full copy of its space, and relays keep the last 30 days in full.
The pieces described below are the backup behind both. A segment "lost" on this page is lost
from the pieces; a member device or the hot tier would usually still have it.

## The 10-of-30 arithmetic

A sealed segment is cut into 30 pieces. Any 10 rebuild it. Storage is 3 times the segment.

- **Loss needs 21 of the 30 holders to vanish before a repair.** Repair starts when 22 or fewer
  pieces are healthy, so in normal running a segment has between 23 and 30.
- **Offline is not lost.** A PC switched off for the weekend still holds its piece. A node is
  declared lost after 7 days of silence (light node) or 24 hours (anchor).
- **A repair window** is the time from a loss to a finished repair: the 7-day timeout plus a day
  or two to rebuild, about 9 days.

Model: each holder is lost, independently, with probability `p` during one repair window.

**From a full segment** (30 healthy; loss needs 21 or more lost):

| p per window | 0.01 | 0.02 | 0.05 | 0.10 | 0.20 | 0.30 |
|---|---|---|---|---|---|---|
| P(segment lost) | 1.3e-35 | 2.5e-29 | 4.4e-21 | 5.8e-15 | 4.5e-9 | 7.3e-6 |

At `p = 0.10`, that is about 6 in a million billion per segment per window.

**Waiting one piece above the repair trigger** (the worst case: 23 healthy, loss needs 14 of them).
Expected lost segments a year are for a large network of 100 million segments and 40 windows a
year. The old trigger of 20 is shown for comparison.

| p | Trigger 20 (21 healthy) | Lost a year | Trigger 22 (23 healthy) | Lost a year |
|---|---|---|---|---|
| 0.01 | 2.7e-19 | 1e-9 | 7.5e-23 | 3e-13 |
| 0.03 | 1.2e-13 | 5e-4 | 3.0e-16 | 1e-6 |
| 0.05 | 4.7e-11 | 0.19 | 3.2e-13 | 1e-3 |
| 0.10 | 1.2e-7 | 490 | 3.4e-9 | 14 |

Real values lie between the two tables, because not every segment sits at the trigger.

**From monthly churn to `p`.** Churn is the share of light nodes gone for good in a month. Two
readings for a 9-day window:

| Monthly churn | p, simple (`c × 9/30`) | Worst case lost a year | p, compounding (`1 − (1 − c)^(9/30)`) | Worst case lost a year |
|---|---|---|---|---|
| 10% | 0.030 | about 1e-6 | 0.031 | about 2e-6 |
| 30% | 0.090 | about 3 | 0.101 | about 16 |

At 10% a month the arithmetic holds comfortably. At 30% a month it does not: some segments a
year would be lost from the pieces in a large network. The answer then is a shorter window, an
earlier trigger, or more pieces on always-on servers.

**Can 10 pieces be reached right now?** (This is availability, not durability.)

| Who holds the 30 pieces | P(10 or more reachable) |
|---|---|
| 30 office PCs, each online a third of the time | 0.57 |
| 30 hotel front desks, each online 90% of the time | above 0.999999 |
| 6 always-on anchors (99%) + 24 office PCs | 0.978 |
| 12 anchors from 2 operators + 18 office PCs | above 0.9999 |
| 10-of-50 on office PCs (5 times the storage) | 0.987 |

Office PCs alone give about even odds: with 30 pieces and a third online, on average exactly 10 are
there. That is why at least 6 pieces of every segment go to always-on anchors. Repair does not
need 10 at once: pieces never change, so it can collect them over hours.

## The spread rule

Real failures are not independent. A platform goes out of business and its customers uninstall
its app; an operator's account is compromised; a bad release wipes disks; an internet provider
goes down. So no group may hold more than its share of a segment:

- at most 6 pieces with one platform's customers or one operator;
- at most 6 with one internet provider;
- at most 3 in one of 15 release groups;
- at most 1 at one customer site, and none at the space's own site;
- at least 6 on anchors.

**Whole groups gone, from 30 healthy,** with independent `p = 0.05` on the rest:

| Groups gone | Pieces left | P(loss) |
|---|---|---|
| 1 | 24 | 2.6e-14 |
| 2 | 18 | 6.3e-8 |
| 3 | 12 | 0.02 |

**Two groups gone from a segment waiting at the trigger.** With repair at 22, the worst case is
23 healthy minus 12, which leaves 11: the segment survives outright, and with `p = 0.01` on the
rest the chance of losing 2 more before repair is 0.5%. With a trigger of 20 it would leave 9:
lost. That is why the trigger is 22. It costs about 25% more repair traffic.

**A bad release, worst case.** A release group holds at most 3 pieces of a segment.

| Groups wiped | From 30 healthy, left | From 23 healthy, left |
|---|---|---|
| 4 | 18 | 11 |
| 6 | 12 | 5 |
| 7 | 9 | 2 |

Stopping a rollout at 6 groups protects a full segment but not one waiting at the trigger.
Stopping at 4 protects both. The coordinator stops at 4.

## What the simulator found

[`crates/sim`](../../crates/sim) does two things: the exact arithmetic above (its unit tests
check every figure), and an event simulation that runs the real placement and repair code from
`crates/pieces` on one region of 300 light nodes and 30 anchors, 300 segments, one epoch a day,
over about six months. Full output: [`crates/sim/REPORT.md`](../../crates/sim/REPORT.md).

```bash
cargo run -p haystash-sim -- tables     # the arithmetic above
cargo run -p haystash-sim -- list       # the scenarios
cargo run -p haystash-sim -- report     # every scenario, seed 1 (about a minute)
cargo run -p haystash-sim -- run bad-release --seed 7
```

Each scenario's result, from `REPORT.md` (seed 1, default sizes):

| Scenario | Result |
|---|---|
| `single-platform` | One platform, one operator. Under-spread all of the time: one group held up to 15 pieces of a segment. Nothing lost; when the platform's light nodes all went at once, the closest call fell to 14 of 30. |
| `five-platforms` | Five platforms, three operators. The spread rule held for every segment. Nothing lost; closest call 19 of 30; 10 pieces reachable 99.9% of the time. |
| `office-pcs` | Light nodes online a third of the time, with holidays. Nothing lost. Availability 97.6% on average, 94.7% on the worst day. 265 nodes declared lost while still alive (holidays longer than 7 days). |
| `hotel-desks` | Light nodes online 90% of the time. Nothing lost; availability 100%. |
| `churn-10` | 10% of light nodes gone each month. Nothing lost; closest call 19 of 30. A light node moved about 7.5 MB a day. |
| `churn-30` | 30% gone each month. Nothing lost in a run this size; closest call 17 of 30. Repair moved 0.39 times the stored bytes a month, against 0.05 at 10%; a light node moved about 12.9 MB a day. |
| `platform-exit` | A whole platform leaves on day 60. Nothing lost; closest call 16 of 30, because the spread rule had capped it at 6 pieces. |
| `bad-release` | A release that wipes disks. Stopped at 6 of 15 groups: 1 segment lost. Not stopped (10 groups): 238 lost. Stopped at 4: none lost. |
| `two-groups-at-trigger` | Every segment at 23 pieces when two whole platforms vanish. Trigger 22: none lost. Trigger 20: all 300 lost. Trigger 22 with 10% churn running during the 7-day wait: 8 of 300 lost (2.7%). |
| `operator-outage` | One operator down for 2 days. Nothing lost, but its anchors were declared lost after 24 hours and everything they held was rebuilt; worst-day availability 94.0%. |
| `isp-outage` | One internet provider down for 3 days. Nothing lost and no repair, since 3 days is under the light-node timeout; worst-day availability 98.3%. |

"Nothing lost" in a run of a few hundred segments says the rules behave; it does not measure a
rare-event rate. Rates come from the arithmetic.

## Where the design is thin

The simulator showed these. None is fixed in the design yet unless stated.

1. **One platform and one operator cannot meet the spread rule.** With only two groups, pieces
   split about 15 and 15 between light nodes and anchors, so light nodes hold about 47% of
   pieces and one platform-wide event takes up to 15 pieces of every segment. A segment at the
   trigger could keep as few as 8. A network made largely of customers' PCs needs about five
   platforms that each bring PCs, and several anchor operators.
2. **A rollout must stop at 4 of 15 release groups**, not 6 as first designed. Changed in the
   code.
3. **Group failures need a direct signal.** When a whole platform or operator disappears, waiting
   out each node's 7-day timeout lets ordinary churn eat into the remaining pieces (8 of 300
   lost in the test above). The coordinator must learn of a group failure directly. An
   administrator can mark a whole group lost by hand; nothing detects it automatically.
4. **Timeouts cause needless rebuilds.** The 24-hour anchor timeout turns any day-long operator
   outage into a rebuild of everything that operator holds. Office PCs away for more than 7 days
   are declared lost and their pieces rebuilt for nothing. Neither loses data; both cost
   traffic.
5. **The simple churn conversion understated risk.** Reading "30% a month" as compounding gives
   about 16 worst-case losses a year instead of about 3 (table above). The conclusion, that 30%
   is too much, is unchanged.
6. **Repair load falls on anchors.** Repair takes its sources from anchors first, so a light
   node serves far less as a source than the design assumed, and anchors carry the rest.

## What is not modelled

- More than one region or cell, residency, and moving nodes between cells.
- The hot tier and member devices (so "lost" means lost from the pieces only).
- Time inside a day: transfer times, the 50 MB a day light-node traffic cap, nights and
  weekends (only multi-day absences and an average online share are modelled).
- Graceful leaving, audit sampling (a wiped node is caught the first day it is seen), cheating
  nodes, recuts and manifests.
- Disk pressure: no light node comes near its 500 MB at these sizes.
- Rare events: a run has a few hundred segments.
- The absence and churn rates themselves. They are guesses, passed in as parameters.

## What follows

**Real churn is unmeasured.** Every durability figure on this page rests on how often customers'
PCs disappear for good, and nobody has measured it on real installations. Until it has been
measured, and until there are enough independent platforms and operators to meet the spread
rule, **a sealed copy of each segment in ordinary cloud storage is part of the design**. That
safety copy is not built in the prototype.
