# Detection lab results

Nightly results of the Docker detection lab: every reference detection scored against simulator ground truth. This branch is written by the `Lab end-to-end` workflow; don't edit it by hand.

## Latest run

2026-12-25 14:01 UTC, commit [`9493563`](https://github.com/1337-llama/QUIC-Research-and-Defense/commit/9493563567f0f40b9b6ed5724314084bc08642b5): gates passed. 82 sessions (25 malicious, 57 benign). [Workflow run](https://github.com/1337-llama/QUIC-Research-and-Defense/actions/runs/51795470015).

| Detector | Precision | Recall | F1 | Recall change |
|---|---:|---:|---:|---:|
| `(any)` | 1.000 | 1.000 | 1.000 | 0 |
| `intra-connection-cadence` | 1.000 | 0.040 | 0.077 | 0 |
| `long-connection` | 1.000 | 0.040 | 0.077 | 0 |
| `periodic-connections` | 1.000 | 0.280 | 0.438 | 0 |
| `unapproved-destination` | 1.000 | 1.000 | 1.000 | 0 |
| `zeek:QUICHunt::Long_QUIC_Connection` | 1.000 | 0.040 | 0.077 | 0 |
| `zeek:QUICHunt::Unapproved_QUIC_Destination` | 1.000 | 0.560 | 0.718 | 0 |

## Over time

![Precision and recall per detector, last 30 runs](trend.svg)

## Recent runs

The table view of the chart's combined score, newest first.

| Time (UTC) | Commit | Gates | Sessions | `(any)` precision | `(any)` recall | Run |
|---|---|---|---:|---:|---:|---|
| 2026-12-25 14:01 | [`9493563`](https://github.com/1337-llama/QUIC-Research-and-Defense/commit/9493563567f0f40b9b6ed5724314084bc08642b5) | passed | 82 | 1.000 | 1.000 | [log](https://github.com/1337-llama/QUIC-Research-and-Defense/actions/runs/51795470015) |
| 2026-12-24 14:05 | [`9493563`](https://github.com/1337-llama/QUIC-Research-and-Defense/commit/9493563567f0f40b9b6ed5724314084bc08642b5) | passed | 79 | 1.000 | 1.000 | [log](https://github.com/1337-llama/QUIC-Research-and-Defense/actions/runs/51599573470) |
| 2026-12-23 14:02 | [`9493563`](https://github.com/1337-llama/QUIC-Research-and-Defense/commit/9493563567f0f40b9b6ed5724314084bc08642b5) | passed | 78 | 1.000 | 1.000 | [log](https://github.com/1337-llama/QUIC-Research-and-Defense/actions/runs/51349040182) |
| 2026-12-22 14:15 | [`9493563`](https://github.com/1337-llama/QUIC-Research-and-Defense/commit/9493563567f0f40b9b6ed5724314084bc08642b5) | passed | 79 | 1.000 | 1.000 | [log](https://github.com/1337-llama/QUIC-Research-and-Defense/actions/runs/51077910130) |
| 2026-12-21 15:37 | [`9493563`](https://github.com/1337-llama/QUIC-Research-and-Defense/commit/9493563567f0f40b9b6ed5724314084bc08642b5) | passed | 80 | 1.000 | 1.000 | [log](https://github.com/1337-llama/QUIC-Research-and-Defense/actions/runs/50834567741) |
| 2026-12-20 12:33 | [`9493563`](https://github.com/1337-llama/QUIC-Research-and-Defense/commit/9493563567f0f40b9b6ed5724314084bc08642b5) | passed | 82 | 1.000 | 1.000 | [log](https://github.com/1337-llama/QUIC-Research-and-Defense/actions/runs/50624803733) |
| 2026-12-19 12:24 | [`9493563`](https://github.com/1337-llama/QUIC-Research-and-Defense/commit/9493563567f0f40b9b6ed5724314084bc08642b5) | passed | 80 | 1.000 | 1.000 | [log](https://github.com/1337-llama/QUIC-Research-and-Defense/actions/runs/50486269174) |
| 2026-12-18 12:59 | [`9493563`](https://github.com/1337-llama/QUIC-Research-and-Defense/commit/9493563567f0f40b9b6ed5724314084bc08642b5) | passed | 77 | 1.000 | 1.000 | [log](https://github.com/1337-llama/QUIC-Research-and-Defense/actions/runs/50299035203) |
| 2026-12-17 13:20 | [`9493563`](https://github.com/1337-llama/QUIC-Research-and-Defense/commit/9493563567f0f40b9b6ed5724314084bc08642b5) | passed | 86 | 1.000 | 1.000 | [log](https://github.com/1337-llama/QUIC-Research-and-Defense/actions/runs/50060963844) |
| 2026-12-16 17:26 | [`9493563`](https://github.com/1337-llama/QUIC-Research-and-Defense/commit/9493563567f0f40b9b6ed5724314084bc08642b5) | passed | 74 | 1.000 | 1.000 | [log](https://github.com/1337-llama/QUIC-Research-and-Defense/actions/runs/49857212376) |
| 2026-12-16 02:30 | [`9493563`](https://github.com/1337-llama/QUIC-Research-and-Defense/commit/9493563567f0f40b9b6ed5724314084bc08642b5) | passed | 78 | 1.000 | 1.000 | [log](https://github.com/1337-llama/QUIC-Research-and-Defense/actions/runs/49701051422) |
| 2026-12-15 02:02 | [`9493563`](https://github.com/1337-llama/QUIC-Research-and-Defense/commit/9493563567f0f40b9b6ed5724314084bc08642b5) | passed | 82 | 1.000 | 1.000 | [log](https://github.com/1337-llama/QUIC-Research-and-Defense/actions/runs/49442200563) |
| 2026-12-13 21:51 | [`9493563`](https://github.com/1337-llama/QUIC-Research-and-Defense/commit/9493563567f0f40b9b6ed5724314084bc08642b5) | passed | 88 | 1.000 | 1.000 | [log](https://github.com/1337-llama/QUIC-Research-and-Defense/actions/runs/49167886731) |
| 2026-12-12 22:24 | [`9493563`](https://github.com/1337-llama/QUIC-Research-and-Defense/commit/9493563567f0f40b9b6ed5724314084bc08642b5) | passed | 85 | 1.000 | 1.000 | [log](https://github.com/1337-llama/QUIC-Research-and-Defense/actions/runs/49033344315) |
| 2026-12-11 23:44 | [`9493563`](https://github.com/1337-llama/QUIC-Research-and-Defense/commit/9493563567f0f40b9b6ed5724314084bc08642b5) | passed | 80 | 1.000 | 1.000 | [log](https://github.com/1337-llama/QUIC-Research-and-Defense/actions/runs/48899281757) |
| 2026-12-10 22:59 | [`9493563`](https://github.com/1337-llama/QUIC-Research-and-Defense/commit/9493563567f0f40b9b6ed5724314084bc08642b5) | passed | 75 | 1.000 | 1.000 | [log](https://github.com/1337-llama/QUIC-Research-and-Defense/actions/runs/48666773947) |
| 2026-12-09 21:16 | [`9493563`](https://github.com/1337-llama/QUIC-Research-and-Defense/commit/9493563567f0f40b9b6ed5724314084bc08642b5) | passed | 76 | 1.000 | 1.000 | [log](https://github.com/1337-llama/QUIC-Research-and-Defense/actions/runs/48405753054) |
| 2026-12-08 18:43 | [`9493563`](https://github.com/1337-llama/QUIC-Research-and-Defense/commit/9493563567f0f40b9b6ed5724314084bc08642b5) | passed | 79 | 1.000 | 1.000 | [log](https://github.com/1337-llama/QUIC-Research-and-Defense/actions/runs/48131835391) |
| 2026-12-07 19:51 | [`9493563`](https://github.com/1337-llama/QUIC-Research-and-Defense/commit/9493563567f0f40b9b6ed5724314084bc08642b5) | passed | 77 | 1.000 | 1.000 | [log](https://github.com/1337-llama/QUIC-Research-and-Defense/actions/runs/47902386842) |
| 2026-12-06 15:51 | [`9493563`](https://github.com/1337-llama/QUIC-Research-and-Defense/commit/9493563567f0f40b9b6ed5724314084bc08642b5) | passed | 87 | 1.000 | 1.000 | [log](https://github.com/1337-llama/QUIC-Research-and-Defense/actions/runs/47668644011) |
| 2026-12-05 15:49 | [`9493563`](https://github.com/1337-llama/QUIC-Research-and-Defense/commit/9493563567f0f40b9b6ed5724314084bc08642b5) | passed | 84 | 1.000 | 1.000 | [log](https://github.com/1337-llama/QUIC-Research-and-Defense/actions/runs/47537664996) |
| 2026-12-04 15:02 | [`9493563`](https://github.com/1337-llama/QUIC-Research-and-Defense/commit/9493563567f0f40b9b6ed5724314084bc08642b5) | passed | 81 | 1.000 | 1.000 | [log](https://github.com/1337-llama/QUIC-Research-and-Defense/actions/runs/47359057552) |
| 2026-12-03 07:38 | [`9493563`](https://github.com/1337-llama/QUIC-Research-and-Defense/commit/9493563567f0f40b9b6ed5724314084bc08642b5) | passed | 84 | 1.000 | 1.000 | [log](https://github.com/1337-llama/QUIC-Research-and-Defense/actions/runs/47058535018) |
| 2026-12-02 02:50 | [`9493563`](https://github.com/1337-llama/QUIC-Research-and-Defense/commit/9493563567f0f40b9b6ed5724314084bc08642b5) | passed | 87 | 1.000 | 1.000 | [log](https://github.com/1337-llama/QUIC-Research-and-Defense/actions/runs/46797018210) |
| 2026-11-30 19:27 | [`9493563`](https://github.com/1337-llama/QUIC-Research-and-Defense/commit/9493563567f0f40b9b6ed5724314084bc08642b5) | passed | 84 | 1.000 | 1.000 | [log](https://github.com/1337-llama/QUIC-Research-and-Defense/actions/runs/46494044885) |
| 2026-11-29 15:44 | [`9493563`](https://github.com/1337-llama/QUIC-Research-and-Defense/commit/9493563567f0f40b9b6ed5724314084bc08642b5) | passed | 87 | 1.000 | 1.000 | [log](https://github.com/1337-llama/QUIC-Research-and-Defense/actions/runs/46279409080) |
| 2026-11-28 15:44 | [`9493563`](https://github.com/1337-llama/QUIC-Research-and-Defense/commit/9493563567f0f40b9b6ed5724314084bc08642b5) | passed | 80 | 1.000 | 1.000 | [log](https://github.com/1337-llama/QUIC-Research-and-Defense/actions/runs/46160712086) |
| 2026-11-27 16:50 | [`9493563`](https://github.com/1337-llama/QUIC-Research-and-Defense/commit/9493563567f0f40b9b6ed5724314084bc08642b5) | passed | 78 | 1.000 | 1.000 | [log](https://github.com/1337-llama/QUIC-Research-and-Defense/actions/runs/46035952918) |
| 2026-11-26 17:05 | [`9493563`](https://github.com/1337-llama/QUIC-Research-and-Defense/commit/9493563567f0f40b9b6ed5724314084bc08642b5) | passed | 77 | 1.000 | 1.000 | [log](https://github.com/1337-llama/QUIC-Research-and-Defense/actions/runs/45863517050) |
| 2026-11-26 05:40 | [`897ef49`](https://github.com/1337-llama/QUIC-Research-and-Defense/commit/897ef49135cae40847030c1e23a6f038e449d632) | passed | 81 | 1.000 | 1.000 | [log](https://github.com/1337-llama/QUIC-Research-and-Defense/actions/runs/45762225066) |
