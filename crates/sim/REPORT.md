## Measured results (haystash-sim)

Produced by `haystash-sim report`. Each scenario is one cell of nodes over a few months, one epoch a day, with segments placed by the real placement rule and repaired by the real repair planner from `haystash-pieces`. Small networks and short runs: these numbers show how the rules behave and where they break, not rare-event probabilities, which come from the exact math (`haystash-sim tables`). Assumptions and limits are in `crates/sim/NOTES.md`.

### `single-platform`

Phase 2 reality: one platform's light nodes and one operator's anchors.

**Verdict.** Under-spread 100.0% of the time, and the simulator says so: with one platform and one operator the spread rule cannot be met. One group holds up to 15 pieces of a segment (cap 6), light nodes hold 47.2% of pieces. Nothing lost; the closest call kept 20 of 30 pieces (10 needed) from independent churn, but one platform-wide event (its app, its customers) takes up to 15 pieces of every segment at once: when the platform's light nodes all went on day 60, 0 segments lost and the closest call fell to 14 of 30. Keep the cloud safety copy.

| Measure | 1 platform, 1 operator | same, platform's light nodes gone on day 60 |
|---|---|---|
| Light nodes / anchors / segments / days | 300 / 30 / 300 / 180 | 300 / 30 / 300 / 180 |
| Seed | 1 | 1 |
| Segments (incl. turnover) | 939 | 943 |
| Segments lost | 0 | 0 |
| Segments that fell to exactly 10 | 0 | 0 |
| Fewest pieces a recoverable segment had | 20 | 14 |
| Under-spread, share of segment-days | 100.0% | 100.0% |
| Most pieces of a segment in one group | 15 | 30 |
| Pieces on light nodes | 47.2% | 15.9% |
| Instant availability, mean | 100.0% | 100.0% |
| Instant availability, worst day | 100.0% | 100.0% |
| Repairs / pieces rebuilt | 118 / 951 | 299 / 4552 |
| Repairs that waited for sources | 0 | 0 |
| Repair traffic a month, x stored bytes | 0.04 | 0.14 |
| Anchor repair traffic a month, x anchor holdings | 0.14 | 0.34 |
| Light node MB/day (500 MB held): total | 7.5 | 7.6 |
| new placements | 6.9 | 7.4 |
| repair, receiving | 0.5 | 0.1 |
| repair, serving as source | 0.0 | 0.0 |
| audits | 0.14 | 0.14 |
| Nodes declared lost / of them still alive | 203 / 13 | 368 / 6 |

### `five-platforms`

Five platforms bring light nodes, three operators run anchors.

**Verdict.** Nothing lost; the closest call kept 19 of 30 pieces (10 needed). Every segment met the spread rule (0.0% under-spread) and 10 pieces were reachable 99.9% of the time.

| Measure | 5 platforms, 3 operators |
|---|---|
| Light nodes / anchors / segments / days | 300 / 30 / 300 / 180 |
| Seed | 1 |
| Segments (incl. turnover) | 927 |
| Segments lost | 0 |
| Segments that fell to exactly 10 | 0 |
| Fewest pieces a recoverable segment had | 19 |
| Under-spread, share of segment-days | 0.0% |
| Most pieces of a segment in one group | 6 |
| Pieces on light nodes | 71.2% |
| Instant availability, mean | 99.9% |
| Instant availability, worst day | 99.0% |
| Repairs / pieces rebuilt | 144 / 1166 |
| Repairs that waited for sources | 0 |
| Repair traffic a month, x stored bytes | 0.05 |
| Anchor repair traffic a month, x anchor holdings | 0.27 |
| Light node MB/day (500 MB held): total | 7.5 |
| new placements | 6.6 |
| repair, receiving | 0.5 |
| repair, serving as source | 0.2 |
| audits | 0.14 |
| Nodes declared lost / of them still alive | 181 / 12 |

### `office-pcs`

Five platforms; light nodes are office PCs online a third of the time, with holidays.

**Verdict.** Nothing lost; the closest call kept 18 of 30 pieces (10 needed). With PCs online a third of the time, the anchor pieces keep instant availability at 97.6% on average (94.7% on the worst day; design §6.3 gives 0.978 for exactly 6 anchor pieces and 24 PCs). Holidays longer than the 7-day timeout caused 265 false loss declarations, which is repair traffic for nothing.

| Measure | online 1/3 |
|---|---|
| Light nodes / anchors / segments / days | 300 / 30 / 300 / 180 |
| Seed | 1 |
| Segments (incl. turnover) | 945 |
| Segments lost | 0 |
| Segments that fell to exactly 10 | 0 |
| Fewest pieces a recoverable segment had | 18 |
| Under-spread, share of segment-days | 0.0% |
| Most pieces of a segment in one group | 6 |
| Pieces on light nodes | 68.7% |
| Instant availability, mean | 97.6% |
| Instant availability, worst day | 94.7% |
| Repairs / pieces rebuilt | 705 / 5785 |
| Repairs that waited for sources | 0 |
| Repair traffic a month, x stored bytes | 0.27 |
| Anchor repair traffic a month, x anchor holdings | 1.27 |
| Light node MB/day (500 MB held): total | 10.8 |
| new placements | 7.2 |
| repair, receiving | 2.7 |
| repair, serving as source | 0.7 |
| audits | 0.14 |
| Nodes declared lost / of them still alive | 440 / 265 |

### `hotel-desks`

Five platforms; light nodes are hotel front desks online 90% of the time.

**Verdict.** Nothing lost; the closest call kept 19 of 30 pieces (10 needed). Front desks are online almost always: availability 100.0% on average.

| Measure | online 90% |
|---|---|
| Light nodes / anchors / segments / days | 300 / 30 / 300 / 180 |
| Seed | 1 |
| Segments (incl. turnover) | 901 |
| Segments lost | 0 |
| Segments that fell to exactly 10 | 0 |
| Fewest pieces a recoverable segment had | 19 |
| Under-spread, share of segment-days | 0.0% |
| Most pieces of a segment in one group | 6 |
| Pieces on light nodes | 71.5% |
| Instant availability, mean | 100.0% |
| Instant availability, worst day | 100.0% |
| Repairs / pieces rebuilt | 225 / 1821 |
| Repairs that waited for sources | 0 |
| Repair traffic a month, x stored bytes | 0.08 |
| Anchor repair traffic a month, x anchor holdings | 0.43 |
| Light node MB/day (500 MB held): total | 7.6 |
| new placements | 6.4 |
| repair, receiving | 0.7 |
| repair, serving as source | 0.3 |
| audits | 0.14 |
| Nodes declared lost / of them still alive | 205 / 4 |

### `churn-10`

Five platforms; 10% of light nodes gone for good each month.

**Verdict.** Nothing lost; the closest call kept 19 of 30 pieces (10 needed) at 10% monthly churn. Repair moved 0.05x the stored bytes a month and a light node about 7.5 MB a day. In a run this size losses are rare events; the exact math (tables, §6.2) gives the per-segment risk.

| Measure | churn 10%/month |
|---|---|
| Light nodes / anchors / segments / days | 300 / 30 / 300 / 180 |
| Seed | 1 |
| Segments (incl. turnover) | 927 |
| Segments lost | 0 |
| Segments that fell to exactly 10 | 0 |
| Fewest pieces a recoverable segment had | 19 |
| Under-spread, share of segment-days | 0.0% |
| Most pieces of a segment in one group | 6 |
| Pieces on light nodes | 71.2% |
| Instant availability, mean | 99.9% |
| Instant availability, worst day | 99.0% |
| Repairs / pieces rebuilt | 144 / 1166 |
| Repairs that waited for sources | 0 |
| Repair traffic a month, x stored bytes | 0.05 |
| Anchor repair traffic a month, x anchor holdings | 0.27 |
| Light node MB/day (500 MB held): total | 7.5 |
| new placements | 6.6 |
| repair, receiving | 0.5 |
| repair, serving as source | 0.2 |
| audits | 0.14 |
| Nodes declared lost / of them still alive | 181 / 12 |

### `churn-30`

Five platforms; 30% of light nodes gone for good each month.

**Verdict.** Nothing lost; the closest call kept 17 of 30 pieces (10 needed) at 30% monthly churn. Repair moved 0.39x the stored bytes a month and a light node about 12.9 MB a day. In a run this size losses are rare events; the exact math (tables, §6.2) gives the per-segment risk.

| Measure | churn 30%/month |
|---|---|
| Light nodes / anchors / segments / days | 300 / 30 / 300 / 180 |
| Seed | 1 |
| Segments (incl. turnover) | 958 |
| Segments lost | 0 |
| Segments that fell to exactly 10 | 0 |
| Fewest pieces a recoverable segment had | 17 |
| Under-spread, share of segment-days | 0.0% |
| Most pieces of a segment in one group | 6 |
| Pieces on light nodes | 68.3% |
| Instant availability, mean | 99.8% |
| Instant availability, worst day | 98.7% |
| Repairs / pieces rebuilt | 980 / 8086 |
| Repairs that waited for sources | 0 |
| Repair traffic a month, x stored bytes | 0.39 |
| Anchor repair traffic a month, x anchor holdings | 1.80 |
| Light node MB/day (500 MB held): total | 12.9 |
| new placements | 7.7 |
| repair, receiving | 3.8 |
| repair, serving as source | 1.2 |
| audits | 0.14 |
| Nodes declared lost / of them still alive | 597 / 13 |

### `platform-exit`

Five platforms; on day 60 the first platform leaves and all its light nodes go.

**Verdict.** Nothing lost; the closest call kept 16 of 30 pieces (10 needed) when a whole platform left: the spread rule had capped it at 6 pieces of a segment.

| Measure | platform 0 leaves on day 60 |
|---|---|
| Light nodes / anchors / segments / days | 300 / 30 / 300 / 180 |
| Seed | 1 |
| Segments (incl. turnover) | 920 |
| Segments lost | 0 |
| Segments that fell to exactly 10 | 0 |
| Fewest pieces a recoverable segment had | 16 |
| Under-spread, share of segment-days | 0.0% |
| Most pieces of a segment in one group | 6 |
| Pieces on light nodes | 69.7% |
| Instant availability, mean | 99.9% |
| Instant availability, worst day | 98.0% |
| Repairs / pieces rebuilt | 280 / 2458 |
| Repairs that waited for sources | 0 |
| Repair traffic a month, x stored bytes | 0.11 |
| Anchor repair traffic a month, x anchor holdings | 0.52 |
| Light node MB/day (500 MB held): total | 8.1 |
| new placements | 6.6 |
| repair, receiving | 1.0 |
| repair, serving as source | 0.4 |
| audits | 0.14 |
| Nodes declared lost / of them still alive | 219 / 8 |

### `bad-release`

A release that destroys data reaches the first release slots on day 60: stopped at 6 of 15 slots, and without the stop.

**Verdict.** Stopping the rollout at 6 of 15 slots lost 1 segment; letting it reach 10 slots lost 238 segments; stopping at 4 lost 0 segments. The stop at 6 limits the damage but is not a guarantee: a segment already down near the trigger can lose 14 of its 23 pieces in 6 slots. A stop at 4 slots (12 pieces at most) is safe at the trigger.

| Measure | stop at 6 slots | no stop (10 slots) | stop at 4 slots |
|---|---|---|---|
| Light nodes / anchors / segments / days | 300 / 30 / 300 / 180 | 300 / 30 / 300 / 180 | 300 / 30 / 300 / 180 |
| Seed | 1 | 1 | 1 |
| Segments (incl. turnover) | 958 | 610 | 939 |
| Segments lost | 1 | 238 | 0 |
| Segments that fell to exactly 10 | 5 | 42 | 0 |
| Fewest pieces a recoverable segment had | 10 | 10 | 13 |
| Under-spread, share of segment-days | 0.0% | 0.0% | 0.0% |
| Most pieces of a segment in one group | 6 | 6 | 6 |
| Pieces on light nodes | 71.6% | 71.9% | 71.9% |
| Instant availability, mean | 99.5% | 99.0% | 99.7% |
| Instant availability, worst day | 35.1% | 14.9% | 77.7% |
| Repairs / pieces rebuilt | 390 / 4965 | 104 / 1467 | 464 / 4539 |
| Repairs that waited for sources | 23 | 43 | 0 |
| Repair traffic a month, x stored bytes | 0.18 | 0.11 | 0.19 |
| Anchor repair traffic a month, x anchor holdings | 0.86 | 0.51 | 0.95 |
| Light node MB/day (500 MB held): total | 9.8 | 8.6 | 9.4 |
| new placements | 6.9 | 6.8 | 6.7 |
| repair, receiving | 1.7 | 1.1 | 1.6 |
| repair, serving as source | 1.1 | 0.6 | 1.0 |
| audits | 0.14 | 0.14 | 0.14 |
| Nodes declared lost / of them still alive | 197 / 10 | 214 / 10 | 229 / 19 |

### `two-groups-at-trigger`

Every segment sits just above the repair trigger when two whole platforms vanish.

**Verdict.** Trigger 22: 0 of 300 segments lost when two whole groups vanished just above the trigger. Trigger 20: 300 lost. The design's claim holds: 22 survives two group losses, 20 does not. With churn still running during the 7-day wait, trigger 22 lost 8: a double group failure must still be repaired urgently.

| Measure | trigger 22 | trigger 20 | trigger 22, churn 10%/month |
|---|---|---|---|
| Light nodes / anchors / segments / days | 300 / 30 / 300 / 30 | 300 / 30 / 300 / 30 | 300 / 30 / 300 / 30 |
| Seed | 1 | 1 | 1 |
| Segments (incl. turnover) | 300 | 300 | 300 |
| Segments lost | 0 | 300 | 8 |
| Segments that fell to exactly 10 | 0 | 0 | 75 |
| Fewest pieces a recoverable segment had | 11 | 30 | 10 |
| Under-spread, share of segment-days | 60.0% | 0.0% | 59.8% |
| Most pieces of a segment in one group | 10 | 0 | 10 |
| Pieces on light nodes | 69.2% | 80.0% | 68.1% |
| Instant availability, mean | 78.1% | 100.0% | 78.3% |
| Instant availability, worst day | 4.3% | 100.0% | 5.4% |
| Repairs / pieces rebuilt | 300 / 5700 | 0 / 0 | 292 / 5542 |
| Repairs that waited for sources | 0 | 0 | 0 |
| Repair traffic a month, x stored bytes | 1.13 | 0.00 | 1.17 |
| Anchor repair traffic a month, x anchor holdings | 4.95 | 0.00 | 4.93 |
| Light node MB/day (500 MB held): total | 18.0 | 0.1 | 18.9 |
| new placements | 0.0 | 0.0 | 0.0 |
| repair, receiving | 12.0 | 0.0 | 12.5 |
| repair, serving as source | 5.9 | 0.0 | 6.3 |
| audits | 0.14 | 0.14 | 0.14 |
| Nodes declared lost / of them still alive | 146 / 0 | 146 / 0 | 167 / 0 |

### `operator-outage`

Five platforms; one anchor operator is unreachable for 2 days.

**Verdict.** Nothing lost; the closest call kept 17 of 30 pieces (10 needed). A 2-day outage trips the 24-hour anchor timeout, so the operator's anchors are declared lost while alive (18 false declarations in the whole run, background included) and their pieces are rebuilt elsewhere; worst-day availability 94.0%.

| Measure | operator 0 down 2 days |
|---|---|
| Light nodes / anchors / segments / days | 300 / 30 / 300 / 180 |
| Seed | 1 |
| Segments (incl. turnover) | 937 |
| Segments lost | 0 |
| Segments that fell to exactly 10 | 0 |
| Fewest pieces a recoverable segment had | 17 |
| Under-spread, share of segment-days | 0.0% |
| Most pieces of a segment in one group | 6 |
| Pieces on light nodes | 72.8% |
| Instant availability, mean | 99.5% |
| Instant availability, worst day | 94.0% |
| Repairs / pieces rebuilt | 335 / 2788 |
| Repairs that waited for sources | 0 |
| Repair traffic a month, x stored bytes | 0.13 |
| Anchor repair traffic a month, x anchor holdings | 0.66 |
| Light node MB/day (500 MB held): total | 8.5 |
| new placements | 6.7 |
| repair, receiving | 1.0 |
| repair, serving as source | 0.7 |
| audits | 0.14 |
| Nodes declared lost / of them still alive | 223 / 18 |

### `isp-outage`

Five platforms; one internet provider is down for 3 days.

**Verdict.** Nothing lost; the closest call kept 18 of 30 pieces (10 needed). A 3-day provider outage is shorter than the light-node timeout, so it costs availability (worst day 98.3%) but no repair.

| Measure | isp-0 down 3 days |
|---|---|
| Light nodes / anchors / segments / days | 300 / 30 / 300 / 180 |
| Seed | 1 |
| Segments (incl. turnover) | 963 |
| Segments lost | 0 |
| Segments that fell to exactly 10 | 0 |
| Fewest pieces a recoverable segment had | 18 |
| Under-spread, share of segment-days | 0.0% |
| Most pieces of a segment in one group | 6 |
| Pieces on light nodes | 71.4% |
| Instant availability, mean | 99.8% |
| Instant availability, worst day | 98.3% |
| Repairs / pieces rebuilt | 249 / 2024 |
| Repairs that waited for sources | 0 |
| Repair traffic a month, x stored bytes | 0.09 |
| Anchor repair traffic a month, x anchor holdings | 0.47 |
| Light node MB/day (500 MB held): total | 8.4 |
| new placements | 7.1 |
| repair, receiving | 0.8 |
| repair, serving as source | 0.3 |
| audits | 0.14 |
| Nodes declared lost / of them still alive | 226 / 12 |

