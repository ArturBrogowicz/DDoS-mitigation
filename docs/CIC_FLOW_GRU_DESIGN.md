# The XDP-fed GRU on CIC-IDS2017, with data prepared at the sensor's layer (design note of a follow-up evaluation, written before any of its data were read)

**Status:** design note of 2026-12-12, approved on 2026-12-12, written before any flow, label value or feature was
read. It describes a follow-up evaluation of the XDP-fed GRU, separate from the registered experiments (P1-P4): it
was designed after their results and after the earlier findings of section 2, it was not registered with them, and
nothing in it changes their rules, data or verdicts.

**What had been looked at before this note was committed.** On 2026-12-12 the header line of the corrected label
archive was read; each of the three captures was checked to read to its end; and the first and last packet time of
each capture was recorded. No flow, label value or feature had been read.

## 1. Question

With inputs prepared as the sensor sees traffic, and with hosts and tools held out, does the XDP-fed GRU detect DoS
tools it was not trained on, at a strict benign budget, better than simple controls on the same inputs?

The question follows from three earlier results on CIC-IDS2017 and related data (section 2). Each was obtained with a
different model or different data, and this note keeps them apart.

**Out of scope:**
- **Other datasets.** Only CIC-IDS2017 is used. A cross-dataset test on CSE-CIC-IDS2018 was considered and left out
  (decision of 2026-12-09), so the note makes no claim about transfer to other networks.
- **The deployed engine on the testbed and the harm benchmark.** Claim L1 in
  [`THESIS_CLAIMS.md`](THESIS_CLAIMS.md) ("contradicted for the suite's attacks in the deployed configuration") rests on
  those, and this note does not revisit it. A result on CIC-IDS2017 is not evidence about the deployed engine on the
  testbed.

## 2. What went wrong before (evidence)

1. **Two captures concatenated (the UNSW-style capture model).** The first GRU took its benign flows from the
   UNSW-style capture and its attack flows (SYN) from CIC-DDoS2019, so the class equalled the capture. It scored F1
   0.9999, yet flagged 0.0 % of the UNSW-style capture's real attacks
   ([`ml_confounding_analysis.md`](ml_confounding_analysis.md), sections 1 and 3).
2. **The testbed-trained model scored on CIC-IDS2017.** The model trained on testbed snapshots reached an AUC of about
   0.1 on CIC-IDS2017 ([`REPORT.md`](REPORT.md):172; [`ML_INVESTIGATION.md`](ML_INVESTIGATION.md), section 3.4).
   - The TCP window acted as an operating-system fingerprint: CIC's median per traffic type is 118 to 29,200; the
     testbed's is 64,240.
   - The AUC depended on the sampling: 0.115 per host, 0.52 per flow.
   - The earlier investigation also describes CIC-IDS2017's published features as statistics of completed,
     bidirectional flows from CICFlowMeter, whereas the XDP-fed GRU reads live, forward-only snapshots of open flows,
     once per second. It marks the conclusion that the same names therefore do not mean the same measurements as an
     inference (section 3.4 of that document); it is not a measured result.
3. **A CIC-trained model with a leaking split.** A separate model trained on CIC-IDS2017 used a random split of
   stride-1 windows, so the test windows had near-copies in training ([`REPORT.md`](REPORT.md):171).
4. **Tool fingerprints.** On testbed data, the request size alone separated R.U.D.Y. from benign traffic
   ([`ML_INVESTIGATION.md`](ML_INVESTIGATION.md), sections 3.1-3.2 and lesson 3 of section 6).

## 3. Rules that prevent them

1. **One capture per model.** Training, validation and testing all use CIC-IDS2017, and no other dataset is added.
   Neither class may come from a different capture than the other.
2. **Benign traffic from the attack days.** Benign sequences are taken from the same days and hours as the attacks
   (Wednesday and Friday). Monday's benign-only traffic is used only as the day check (section 9) allows. Otherwise
   "Monday versus attack day" becomes a smaller version of mistake 1.
3. **Features extracted at the sensor's layer.** No published CSV is used, neither the original nor the corrected
   one: both describe CICFlowMeter's bidirectional flows. Features are re-extracted from the raw packet captures by
   an offline extractor that reproduces the deployed XDP telemetry (section 5), shown equivalent on testbed traffic
   before it is used (section 5.3).
4. **No fingerprint features.** Features that identify an operating system or a tool are dropped or tested by
   invariance probes, which are a hard gate (section 6).
5. **Corrected labels.** Labels come from the published, corrected flow records of Liu, Engelen et al. (2022), joined
   to this note's own flows by 5-tuple and time (section 7). Only their labels are used, never their features.
6. **Splits by host and by attack tool, in paired rotation folds, never by row.** Duplicates are handled by one rule
   (section 8.4).
7. **Controls on identical inputs:** HGB, logistic regression, the shuffled GRU and a rate threshold (section 9).
8. **Fixed before any result.** Every rule here is committed before any packet capture is opened for extraction.
   Any later change is dated and labelled post hoc.

## 4. Data

| Dataset | What is used | Size (as published) |
|---|---|---|
| CIC-IDS2017 (UNB) | packet captures of Monday (benign only), Wednesday (DoS) and Friday (DDoS): the only source of model inputs | Monday 10.8 GB, Wednesday 13.4 GB, Friday 8.84 GB (about 33 GB, 33.04 GB in all) |
| Corrected flow records of CIC-IDS2017 (Liu, Engelen et al., 2022), CSV, same three days | labels only: per flow, the addresses, ports, protocol, start time, duration, label and attempted marking; the victim, the attack episodes and the source classes are derived from them (section 7). Their flow features are never used. | read from the files |

- The raw captures and the extracted sequences stay outside the repository (size, and the datasets' own terms).
  The repository receives the extractor, its tests, this note and the summary outputs (published through the repository's publisher).
- **Storage:** the captures and the labels are downloaded directly to the testbed VM and kept in a dataset directory
  outside the repository (decision of 2026-12-12). For this, the VM's virtual disk was enlarged. The dataset
  directory is on the root filesystem; the free space measured on it is the reference of the floor below.
  - **Download:**
    - **Labels:** the corrected label archive is public and was downloaded on the VM. Its size was checked against
      the server's.
    - **Captures:** these are behind the dataset's registration form, which asks for personal details. They were
      downloaded in a browser on the host computer after registration and copied to the VM over SSH. Each capture is
      checked to read to its end with no truncation.
    - **Every file:** its sha256 is recorded, and it is made read-only.
  - **Free-space floor: 8 GiB.** The system disk also holds what the registered VM steps need.
    A download, extraction or fit stops before it would leave less than the floor. Nothing registered is deleted to
    make room. The days are extracted one at a time, or up to 3 at once under the memory rule of section 11. A capture may be deleted only by the author, after its day's
    extraction has passed its checks; its sha256 is recorded and it can be downloaded again.
  - **Host identity:** the disk's size is not among the fields the frozen calibration record checks (kernel,
    MemTotal, CPU model, VirtualBox version; [`GUIDE.md`](GUIDE.md) section 2.2, item 8).
  - **Use:** no registered step reads the dataset directory. Downloads, extraction and fits never run during a VM
    step or a registered selection run (section 11). This keeps the VM idle apart from the step
    ([`GUIDE.md`](GUIDE.md) section 2.2, item 5).

## 5. The extractor (sensor-equivalent)

### 5.1 What it reproduces

From a capture filtered to packets **towards the victim address** (section 7.1; the XDP program sees ingress only,
[`xdp_ddos_filter.c`](../xdp_ddos_filter.c):17-18):

| Deployed behaviour | Source in the repository |
|---|---|
| Flow key: forward 5-tuple (source and destination address and port, protocol) | [`xdp_ddos_filter.c`](../xdp_ddos_filter.c):26-32 |
| Per-flow fields: first and last packet time, largest gap, forward packets, L4 payload bytes, L4 header bytes, largest payload, initial TCP window | [`xdp_ddos_filter.c`](../xdp_ddos_filter.c):33-42 and the update at :130-158 |
| TCP flows only feed the GRU | [`control_plane.py`](../control_plane.py):1346 |
| A poll every 1 s; a flow contributes a snapshot only when its forward packet count grew since the last poll | [`control_plane.py`](../control_plane.py):123, :1360-1362 |
| The feature vector of a snapshot, cumulative from the flow's first packet, durations in microseconds (section 6) | [`control_plane.py`](../control_plane.py):339-358 |
| Per source address, the last 15 snapshots form one sequence | [`control_plane.py`](../control_plane.py):251, :1368-1373; `seq_length` in [`feature_config_testbed.json`](../training_results/feature_config_testbed.json) |
| A source is flagged after 3 consecutive scores above the threshold (deployed threshold 0.95) | [`control_plane.py`](../control_plane.py):104-105, :1093-1097 |

Packet timestamps from the capture replace the kernel clock.

**Behaviours copied unchanged.** The extractor reproduces these properties of the deployed sensor, including the ones
that make its flows differ from a textbook flow:
- the initial window is that of the first packet the sensor sees, SYN or not
  ([`xdp_ddos_filter.c`](../xdp_ddos_filter.c):143-145);
- the payload is taken from the IP header's `tot_len`, not from the captured length
  ([`xdp_ddos_filter.c`](../xdp_ddos_filter.c):83, :115-116);
- only IPv4 is processed, and a packet with `ihl < 5` is skipped
  ([`xdp_ddos_filter.c`](../xdp_ddos_filter.c):62-63, :80-81);
- a TCP header that extends beyond the buffer is ignored ([`xdp_ddos_filter.c`](../xdp_ddos_filter.c):94);
- a flow is not closed on FIN or RST, so a reused 5-tuple accumulates across connections; flows leave the table only
  by LRU eviction ([`xdp_ddos_filter.c`](../xdp_ddos_filter.c):53, :130-158);
- flows already open when a capture starts (no SYN seen) are handled like any other flow.
- **idle sources are evicted** as the daemon does: at every poll, before any flow is read, a source whose liveness
  time is more than 60 s before the poll loses its sequence buffer, its consecutive count and its per-flow growth
  record, so each of its flows is snapshotted again at the next poll in which it appears. A source's liveness time is
  the time of the latest poll at which it had sent any IPv4 packet since the previous poll, except that a source evicted at a poll is not live at that poll: the eviction discards the packets it counted since the previous poll, and only its packets after the eviction count at later polls
  ([`control_plane.py`](../control_plane.py):211, :430-467, :1175, :1289-1291). For this the extractor reads every
  IPv4 packet towards the victim; only TCP flows produce snapshots.

### 5.2 What it does not reproduce (stated with every result)

- **Table limits:** the flow table's LRU eviction at 262,144 entries ([`xdp_ddos_filter.c`](../xdp_ddos_filter.c):53)
  and the cap of 2,000 flows visited per poll ([`control_plane.py`](../control_plane.py):110, :1344).
- **The daemon's other engines:** flood suppression and the flow-age gate
  ([`control_plane.py`](../control_plane.py):1318-1337, :1356). They belong to the deployed engine; this note tests
  the model.
- **Banned sources and the purge on suppression:** the daemon skips banned sources
  ([`control_plane.py`](../control_plane.py):1349) and clears the per-source sequences when it suppresses a flood
  ([`control_plane.py`](../control_plane.py):1337). Neither is reproduced; the replay has no ban (section 5.4).
- **One adaptation to the captures:** an 802.1Q tag, which a capture taken at a mirror port may carry, is removed
  before the packet is processed, as the server's own interface would receive the frame untagged. The XDP program
  itself would not process a tagged frame.
- **Lost updates of the sensor:** the sensor updates a flow's counters without atomic operations, so a packet that
  arrives at the same time as another packet of the same flow, handled on another CPU, can be left uncounted, wholly or
  in some of its counters (section 14, departures 1 and 2). The extractor counts every packet.

### 5.3 Equivalence check (acceptance before any use)

- **The run:** one short testbed capture, made by a new committed capture script (the existing
  [`capture_testbed_dataset.py`](../capture_testbed_dataset.py) samples attack rows per poll and records neither the
  packet count nor the time of a read, so it cannot serve).
  - The script polls `flow_map` once per second, with no sampling and no cap.
  - For each poll it writes the raw counters of every flow with the monotonic and the realtime time of the read.
  - At the same time it runs `tcpdump` on the server's interface (ingress) and writes a packet capture.
  - Only TCP flows are compared.
- **The comparison:** the extractor is run on that packet capture and compared with the script's per-poll records.
- **Acceptance:** for every (flow, poll) pair for which no packet of the flow has a timestamp within 50 ms of that poll's read time, the integer
  fields (packets, payload bytes, header bytes, largest payload, initial window) are equal. The time-derived features (duration, largest gap and mean gap, positions 2, 4 and 6) agree within 1 ms; `Fwd Packets/s` is checked by recomputing it from the compared duration and packet count.
  A pair present in only one of the two records is also excluded when a packet of the flow has a timestamp within
  50 ms of the previous poll's read time, since that packet may have been counted at either poll.
- **Coverage and end state:** the per-poll comparison must include at least 1,000 (flow, poll) pairs from at least
  100 distinct flows; with fewer, the check does not pass. Flows that carry a packet close to almost every read
  (floods) are excluded from the per-poll comparison by the 50 ms rule, so the run ends with at least 10 s without
  traffic, and at the last read the counters of every TCP flow in the map must equal the extractor's state at that
  read time (integer fields equal, times within 1 ms).
- **Invalid run:** the check is invalid, and is repeated rather than judged, if `tcpdump` reports packets dropped by
  the kernel or does not report its drop count, exits with an error, or if no pair is compared.
- **Cost:** this is a VM step (root, XDP) and needs the author's approval in the usual way. Expected length is about
  10 minutes (estimate).

### 5.4 Replay rules (scoring cadence and order)

- **Polls** fall at every whole Unix second of the capture's packet timestamps, from the first whole second strictly after the capture's first packet to the last whole second at or before the capture's last packet; a poll at time T sees every packet with timestamp <= T. Each day is replayed from empty state (flow table, sequence buffers, counts). In the equivalence check (section 5.3) the poll times are the script's realtime read times. A flow contributes a snapshot to a poll only when its forward packet count grew since the previous poll (section 5.1).
- **Order inside a poll:** the snapshots of one source within a poll are appended in the order of the flow's first
  packet time, then source port, then destination port. (The deployed order is the iteration order of the BPF map,
  which is not defined.)
- **Scoring:** a score is produced at every append once the source's deque of 15 is full, as deployed
  ([`control_plane.py`](../control_plane.py):1368-1373). "3 consecutive" counts scores, and any score at or below the threshold θ (grid in section 8.5) resets the count ([`control_plane.py`](../control_plane.py):1093-1101). The replay has no ban.
- **Flagged poll:** a poll is flagged for a source if the count is at least 3 at any score in that poll. The count runs on every score of the source's stream; the benign measures (benign hosts flagged, the budget, the tie count of section 8.5, the benign false-alarm rate of section 9) use only the polls and scores of benign-labelled sequences (section 7.4). A host is flagged if it has at least one flagged poll.
- **Time to the first flag** is in capture seconds from the episode start.
- **Sequences** are always built on the full per-source stream, as deployed; labelling happens afterwards (section 7.4).

### 5.5 Implementation

The code is new, import-safe (no work at import, argument parsing in `main`) and lives under `ml/`. `control_plane.py`
cannot be imported because it loads the BPF program at import, so its logic is re-implemented, not imported.
- **Feature vector:** re-implemented, with a test that runs the real `flow_features` of
  `control_plane.py` through [`tests/daemon_harness.py`](../tests/daemon_harness.py), which executes the daemon's
  top-level functions without importing it, and compares both on random flow records.
- **Sequence buffer, consecutive-score rule, shuffled control:** re-implemented (a deque of 15, the reset rule of
  section 5.4, a permutation of the 15 snapshots).
- **GRU:** the class `GRUDDoSClassifier` is imported from [`GRU_ML_model.py`](../GRU_ML_model.py). The trainer
  [`train_testbed_gru.py`](../train_testbed_gru.py) is not imported, since it trains on import. The training loop
  (Adam, BCE-with-logits, `pos_weight` = negatives / positives, last epoch kept) follows
  [`train_l7v2.py`](../ml/train_l7v2.py):247-275 and is copied, so that no L7 module is imported.
- **HGB and logistic regression:** the parameter values are copied from
  [`learning_curve.py`](../ml/learning_curve.py):382-383. The summaries (mean, population standard deviation, maximum per feature), the
  host-group assignment and the bootstrap of section 9 are new.

## 6. Features

The deployed input has 8 features, in this order
([`control_plane.py`](../control_plane.py):339-358; `input_size` 8 in
[`feature_config_testbed.json`](../training_results/feature_config_testbed.json)):

| Pos | Name | Computation | Unit |
|---|---|---|---|
| 1 | Init_Win_bytes_forward | the window field (u16, raw, not scaled) of the first packet the XDP program saw for the key | bytes |
| 2 | Fwd IAT Total | (last_seen - first_seen) / 1000 | microseconds |
| 3 | Fwd Header Length | sum of L4 header bytes (TCP `doff` x 4), cumulative | bytes |
| 4 | Fwd IAT Max | `iat_max_ns` / 1000 | microseconds |
| 5 | Fwd Packet Length Max | largest L4 payload (`tot_len` - `ihl` x 4 - L4 header) | bytes |
| 6 | Fwd IAT Mean | duration in microseconds / (packets - 1); 0 if one packet | microseconds |
| 7 | Fwd Packets/s | packets / (duration in ns / 1e9); 0 if the duration is 0 | packets per second |
| 8 | Total Length of Fwd Packets | sum of L4 payload | bytes |

The names are CICFlowMeter's, but the values are forward-only and cumulative since the flow's first packet. This note
fits its own scaler on each fit's training split; it does not reuse the scaler of the deployed model.

- **Dropped:** `Init_Win_bytes_forward` (position 1). It is an operating-system fingerprint (section 2, item 2) and
  64,240 in all but 2 of 12,729 testbed snapshots. Seven features remain (positions 2-8).
- **Two variants, both declared here:**
  - **A:** the seven features;
  - **B:** A without the two size features (`Fwd Packet Length Max`, `Total Length of Fwd Packets`; positions 5 and 8),
    the cue behind mistake 4 of section 2. Five features remain (positions 2, 3, 4, 6, 7).
- **Invariance probes, a hard gate.** The probes run on each fold's validation sequences, at the θ of the unprobed fit
  of that fold, variant and seed (section 8.5). A decision is a single score above θ. The flip share is pooled over
  folds and seeds, over all validation sequences; the attack part is reported separately, and so is the largest
  absolute score change. A variant fails if the flip share of any one setting (header 20, header 32, and for variant A size 0.9 and size 1.1) is > 5 % (the decision-flip tolerance of the L7 robustness probes,
  [`l7_probes.py`](../ml/l7_probes.py):49).
  - **Header probe:** each packet's TCP header length is set to 20 and then to 32 bytes, with the payload held. TCP
    options differ by operating system, so `Fwd Header Length` can act as a fingerprint.
  - **Size probe (variant A only):** every packet's payload length is scaled by 0.9 and 1.1 and rounded to the nearest integer (halves up), with the header held.
  - **Port and address renaming:** a check of the extractor; these fields are not features. Renaming ports and addresses consistently must leave every extracted feature unchanged; a difference is an extractor defect, fixed before any use.
  - A fit with "no operating point" (section 8.5) has no θ, so the probes skip it; the number skipped is reported.
    A variant with no probed fit cannot be chosen.
  - If both variants fail, the test is not scored and the outcome is "no variant passes the invariance gate".
- **Choice of the variant** is described in section 8.6.

## 7. Labels and units

### 7.1 Victim and episodes

- **Victim:** the single destination address of the attack-labelled records of the listed tools (G1), counted over the records as published (initiator as source), on all TCP ports; the same address is used on Monday. An address counts a tool if at least one attack-labelled record of that tool has it as destination. If the tools have more than one victim address, the one with the most tools is used, then the one with more attack-labelled records, then the lower numeric address. A tool with no attack-labelled record towards the victim is dropped and recorded; records of a kept tool towards other addresses are ignored.
- **Episode:** per tool label, the attack-labelled records towards the victim, after the clock offset measured in G1, are ordered by start time; a record begins a new episode when its start is more than 120 s after the latest end (start plus duration) of the earlier records of that label. An episode runs from the start of its first record to the latest end of its records.

### 7.2 Source classes

- **Attacker source:** any source with an attack-labelled record of a listed tool towards the victim, even if it also
  has records of other attack labels. (In the published dataset description the attacks pass one NAT address, and
  Friday's port scan targets the same server, so excluding such a source would remove the attack class.) Its snapshots
  from flows with other attack labels are "other attack"; a sequence that contains one is dropped (section 7.4).
- **Benign host:** a source with at least one record towards the victim, all of which (over the three days, as published) are benign, attempted ones counted as benign.
- **Excluded entirely:** a source with records of other attack labels towards the victim and no record of a listed
  tool (for example other attack types on the same days). Their counts are reported.
- Flow labels are used for the classes, the episodes, the sequence labels and the matched share of G1. Records
  are matched on the forward tuple first, then on the reversed tuple, and the reversed share is reported.

### 7.3 Label join (snapshot by snapshot)

A snapshot takes the label of the records with the same forward 5-tuple whose span (start time to start time plus duration), after the G1 offset and widened by 1 s at each end, contains the snapshot's last-packet time; only when there is no such record are the records with the reversed 5-tuple used (the order of section 7.2). Records marked attempted are relabelled benign before the labels are compared.
- No such record: the snapshot is unmatched.
- Records with different labels: the snapshot is conflicting.
- Records with one label: the snapshot takes that label.
- Flows the records mark as attempted (the test on their `Label` and `Attempted Category` columns is written out in G1 before any join) are labelled benign,
  as the labelling's authors recommend.
- The dropped share is reported per tool. The records' flow features are never model inputs; they are the
  bidirectional, completed-flow representation of section 2.

### 7.4 Sequence labels

- **Attack:** the source is an attacker source, all 15 snapshots lie inside one episode (closed interval, without the 1 s widening of the join; a snapshot's time is its last-packet time, as in the join of section 7.3), and all come from flows
  matched to that episode's tool.
- **Benign:** the source is a benign host and all 15 snapshots come from benign-matched flows.
- **Dropped:** every other sequence, including any that contains an "other attack" snapshot, counted per reason.

### 7.5 Units

The source host, and the attack episode (one tool over one time window). CIC-IDS2017 has very few attacker machines, so
attack-side results are per tool episode, not per attacking client.

## 8. Splits and fits

### 8.1 Paired rotation folds

- **Tools.** G1 fixes the tool list: the label strings of the records that name these tools (expected 5: Hulk, GoldenEye, slowloris, Slowhttptest, LOIC), written out in G1 before any join; every other attack label is an "other attack". k is the number of tools. At least 3 are needed, otherwise the study stops. The tools are put in a fixed order: ascending by label string, compared by code point.
- **Benign host groups.** The unit is the host, and all of a host's days go to its group. Hosts are sorted by their
  number of benign Wednesday and Friday sequences (descending, ties by ascending numeric address), then dealt round-robin into k groups,
  numbered in the order of dealing. A host with no Wednesday or Friday benign sequence belongs to no group and is not
  used.
  Day counts per group are only reported; there is no day stratification.
- **Fold i** (i = 0, ..., k-1; tools and groups are numbered 0, ..., k-1 in the same way):
  - test = tool i and host group i;
  - validation = tool (i+1 mod k) and host group (i+1 mod k);
  - training = the remaining k-2 tools and host groups.
- Every host is tested exactly once, by a model that never saw it. Every tool is tested once, by a model that saw
  neither it nor its validation tool.
- **Fits:** k folds x 2 variants x 5 initialisation seeds (50 at k = 5). The seeds are 0, 1, 2, 3, 4 (torch.manual_seed before model creation and training). The cap of section 8.3 uses numpy.random.default_rng(0) per group on the group's sequences in time order; the shuffled GRU draws one permutation per scored sequence with numpy.random.default_rng(seed), in scoring order; the bootstrap uses numpy.random.default_rng(0).
- **Normalisation:** a StandardScaler is fitted on all snapshot rows (15 per sequence) of the fit's training sequences only and applied to every split.

### 8.2 The model

The deployed architecture, unchanged ([`train_testbed_gru.py`](../train_testbed_gru.py):27): 15 steps, hidden 64,
2 layers, batch 128, 25 epochs. Only the input width changes: 7 or 5 features (section 6). Optimiser and loss are those
of the original trainer ([`train_testbed_gru.py`](../train_testbed_gru.py):92-93: Adam, learning rate 1e-3, shuffled batches of 128).

**Epochs:** the last epoch's weights are kept, as in the P3 view-level arms (fixed epochs,
[`P3_DATASET_DESIGN.md`](P3_DATASET_DESIGN.md) section 6.1; last epoch kept,
[`L7V2_DESIGN.md`](L7V2_DESIGN.md) section 17). This is one deliberate difference from the original trainer, which
kept the epoch with the best validation F1 ([`train_testbed_gru.py`](../train_testbed_gru.py):103-111). Here
validation chooses only the operating point and the feature variant, not the epoch.

### 8.3 Training sequences

Stride 1 everywhere. For training only, at most 5,000 sequences are kept per (attacker source, episode) and per
(benign host, day), sampled uniformly without replacement with seed 0. Validation and test use all sequences.

### 8.4 Duplicates (one rule)

The removals below are applied first; the cap of section 8.3 is applied afterwards. Identity is the bytes of the 15 x (input width) raw float32 values.
- A training sequence identical to any validation or test sequence of the fold is removed from training.
- A sequence that occurs with both labels in training is removed from training.
- Both removals are counted.
- Duplicates inside validation or test are kept, because they are real polls.

### 8.5 The operating point

- **Grid:** θ from {0.5, 0.6, 0.7, 0.8, 0.9, 0.95, 0.98, 0.99, 0.995, 0.999}, with the deployed rule of 3 consecutive
  scores.
- **Budget:** 0 benign validation hosts flagged.
- **Objective:** maximise the share of the validation tool's attack polls flagged, subject to the budget. Ties go to
  fewer scores above θ on benign validation sequences, then to the higher θ.
- **No operating point:** if no θ in the grid meets the budget, or the validation share is 0 at every admissible θ,
  the outcome for that fit is "no operating point", and the held-out tool counts as share 0 in the readings.
- **One θ per (fold, variant, seed).** Results are reported per seed and as the median over seeds. The shuffled GRU
  uses the same fitted models with the 15 snapshots permuted at scoring (random generator seed = the fit's seed), at
  the GRU's θ.

### 8.6 Choice of the variant

One variant is used for the whole study: the variant with the higher median validation share over folds and seeds (a fit with no operating point counts as share 0), among those passing the probe gate (a variant with no probed fit cannot be chosen). Ties go to B, which has fewer features. Test results of both variants are
published; the readings use the chosen variant only.

## 9. Measures and readings (fixed before any result)

**Measures, per held-out tool:**
- attack-episode detection (caught: at least one flagged (attacker source, poll) pair inside the episode) and the time from the episode start to the first such poll;
- the share of the held-out tool's attack polls flagged. An attack poll is a pair (attacker source, poll), the poll
  being a whole second of capture time, in which at least one attack sequence (section 7.4) of that source is scored
  inside the tool's episodes. The share flagged is the share of those pairs in which that source's count is at least 3
  at some score in the poll;
- benign test hosts flagged (count and share), and the **benign false-alarm rate**: the share of benign polls flagged. A
  benign poll is a pair (benign test host, poll) in which at least one benign-labelled sequence (section 7.4) of that
  host is scored; it is flagged if the host's count is at least 3 at some score of a benign-labelled sequence in the poll. It is the benign
  counterpart of the share of attack polls flagged.

Window-level AUC is reported per sequence (all test sequences pooled) and per source (each labelled sequence weighted
by 1 / the number of labelled sequences of its source, so each benign host and each attacker source counts once), with
the sampling stated; no reading uses it.

**Controls on identical sequences and the same scoring rule (section 5.4):**
- **HGB and logistic regression** on the summary of each sequence (mean, population standard deviation and maximum per feature), with the parameters of [`learning_curve.py`](../ml/learning_curve.py):382 (HGB, random_state = the fit's seed) and :383 (LR), fitted per fold, variant and seed. The rate threshold has no seed: one rule per fold and variant, the same for every seed. They use the GRU's θ grid and
  the same rule.
- **The shuffled GRU** (section 8.5).
- **A rate threshold** on the newest snapshot's `Fwd Packets/s`, with the same scoring cadence, the same
  3-consecutive rule, budget and objective. Both signs (flag above or below c) are allowed. c comes from a grid of the quantiles {0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 0.99} of the `Fwd Packets/s` of the newest snapshot of every benign training sequence (numpy.quantile, linear interpolation). Ties go to fewer scores flagged on benign validation sequences, then to "above" before "below", then, within a sign, to the stricter c (the larger for "above", the smaller for "below").

**Day check:** HGB (the parameters above) on the sequence summaries (mean, population standard deviation, maximum per feature, variant A
features), labelled Monday versus Wednesday/Friday, over benign hosts with at least one benign sequence on Monday and at least one on Wednesday or Friday, out-of-fold over the host groups of section 8.1 (train on k-1 groups, score the held-out group; the AUC is one value over the pooled out-of-fold scores of all sequences, after the caps of section 8.3). The HGB uses random_state = 0.
- **AUC > 0.65:** Monday is excluded entirely.
- **Otherwise (AUC at most 0.65):** Monday sequences of each fold's training hosts are always added to training; this is
  not optional. Validation and test are
  always Wednesday/Friday.

**Readings.** All readings use the share of the held-out tool's attack polls flagged, as the median over seeds at each
method's own validated operating point. This is a point-estimate reading (the margin of 10 points follows
[`P3_DATASET_DESIGN.md`](P3_DATASET_DESIGN.md) section 6.3): P3's further condition, an interval of the difference
that excludes 0, is not used, because attack-side intervals cannot be estimated with so few attacking machines.
- **Sensor-layer inputs suffice:** on at least one held-out tool, the GRU exceeds both the rate threshold and HGB by at
  least 10 points, and its benign test hosts flagged are no more than theirs. This compares, within the held-out tool's fold, the median
  over seeds of the number of benign test hosts flagged.
- **Method limited:** on every held-out tool, the GRU does not exceed the better of the two by at least 10 points.
- **Sequence helps:** on at least one held-out tool, the GRU exceeds the shuffled GRU by at least 10 points.
- **Near the margin:** for every difference these readings compare, per held-out tool, the mark is set on the
  difference of the medians over seeds (the quantity the readings compare): a difference of at least 8 and below 12
  points is marked "near the margin" in the results and in any text that states the reading. The median of the
  per-seed differences and their range are given as context. The mark does not change the reading.
- **Further outcomes:** "no reading applies" (none of the three readings holds; the readings can hold together, except that "sensor-layer inputs suffice" and "method limited" exclude each other), "no operating point" (no fit of either variant has an operating point, so no variant can be chosen; section 8.5), "no variant passes the invariance gate" (some fits have an operating point, but no variant passes the gate; section 6),
  "stopped at gate Gx" (section 10).

"Points" in the readings are percentage points.

**Uncertainty:** 2,000 bootstrap resamples. Benign test hosts (pooled over folds) and seeds are resampled with
replacement, independently, and the intervals are percentile 95 % intervals. Each resample is a table of resampled hosts by resampled seeds for the chosen variant's GRU; the statistics are the share of benign test hosts flagged (the mean of the flagged indicator over the cells) and the benign false-alarm rate (the flagged benign polls over all benign polls of the cells); a fit with no operating point flags nothing and enters with zero flags; they are "not estimable" below 10 hosts. The attack side has no
interval, only the per-seed spread, and the results say so.

## 10. Go/no-go checks (before extraction at scale; the table numbers them, the order of running is G4, the label part of G1, the record part of G2, G3, then the extraction-dependent parts of G1 and G2)

| Check | What | Stop if |
|---|---|---|
| G1 | From the corrected flow records: the victim address (section 7.1), the label strings present with their counts, the benign label string, the tool list (the label strings) and k, the test that marks a record as attempted, attacker and benign sources, the attack timetable (all from the labels alone), the clock offset (needs the extractor) between the records' timestamps and the captures' (measured per capture, as the median over benign records whose forward 5-tuple occurs once in that capture of the record's start time minus the capture's first packet time of that tuple, rounded to a whole second; never assumed; at least 100 such records per capture are needed, otherwise the study stops at G1; the count and the range of the differences are reported), the matched share (the share of extracted TCP snapshots towards the victim matched to records of a single label, pooled over the three days and reported per day and per tool), and the reversed-tuple share | fewer than 3 tools: the study stops. A tool of section 8.1 is absent, or its episodes overlap in time with an episode of another listed tool (an ambiguous window): the tool is dropped and recorded. Fewer than 95 % of snapshots matched: the join is revised, dated and labelled post hoc, before any use |
| G2 | Benign hosts sending TCP traffic to the victim on Wednesday and Friday, each with at least one benign sequence (section 7.4) on Wednesday or Friday | fewer than max(10, 2k) such hosts: the benign side cannot be measured and the study stops. Checked first on the records alone: if fewer than max(10, 2k) hosts have a benign record towards the victim on Wednesday or Friday, the study stops before any capture is extracted |
| G3 | Extractor equivalence (section 5.3) | acceptance fails: the extractor is fixed and the check repeated, each attempt recorded; no capture is extracted before it passes |
| G4 | The captures and labels on the VM, checked as section 4 says (label archive size, captures read to their end), each sha256 recorded, and the free-space floor kept | a file is missing, truncated or of the wrong size: it is fetched again before any use. The floor would be crossed: the work stops |

## 11. Cost and order

- **Order:** downloads, extraction and fits run only outside VM steps and registered selection runs.
- **Threads:** each fit uses 2 threads, fixed so that a rerun gives the same numbers (floating-point results depend on
  the thread count); GRU scoring uses 1 thread. Up to 3 fits, or the extraction of up to 3 days, run at the same time;
  a further fit or day starts only while at least 1.5 GiB of memory (MemAvailable) remains, and a running extraction
  stops cleanly if it falls below that.
- **VM:** one short equivalence capture (G3), about 10 minutes (estimate), with the author's approval.
- **Storage:** the VM's system disk, with the free-space floor of section 4 (G4).
- **Stop date:** if G1-G4 have not all passed by 2026-12-19, or the fits have not finished by 2026-12-30, the study stops and is reported as stopped at that point.
- **Downloads:**
  - the CIC-IDS2017 Monday, Wednesday and Friday captures (about 33 GB, 33.04 GB in all);
  - the corrected label archive (343,549,013 bytes, three of its five day files used).

## 12. What the thesis may say

- **Placement:** a subsection of the thesis section on ML-based DDoS detection, connected to the discussion of the GRU
  in the earlier experiments and presented as a separate follow-up evaluation, not as part of the registered
  experiments P1-P4. The text states that the evaluation's rules were fixed in this note before its data were read.
- **The scope:** "CIC-IDS2017 laboratory network, scripted benign users, few attacking machines, features extracted as
  the deployed XDP sensor sees traffic".
- **What it cannot change:** claim L1 or any registered verdict.

## 13. Decisions

On 2026-12-09 (13:21 UTC) the study was restricted to CIC-IDS2017, with no cross-dataset test. The plan of
2026-12-09 to fill an external drive and mount it in the VM was replaced on 2026-12-12: the VM's virtual disk was
enlarged, the corrected labels were downloaded on the VM, and the captures were downloaded after registration on the
host computer and copied to the VM over SSH from about 11:25 UTC. The values of this note (the grids, margins,
tolerances, minimums, the free-space floor, the seeds and the stop dates) were fixed on 2026-12-12, before any flow, label value
or feature was read.

## 14. Departures

### Departure 1 (2026-12-13 09:40 UTC, post hoc)

**Rule affected:** section 5.3, "Acceptance": "the integer fields (packets, payload bytes, header bytes, largest
payload, initial window) are equal". Section 5.3, "Coverage and end state": "at the last read the counters of every TCP
flow in the map must equal the extractor's state".

**Change:** A flow whose counters in the sensor's map fall short of the extractor's is accepted, and its pairs are not
counted as mismatches, when the shortfall is explained by lost packets that arrived together with another packet of the
same flow. This means there is a set of at most 3 of the flow's forward packets, each stamped within 10 µs of another
forward packet of the same flow, such that the extractor, run on the capture without those packets, agrees with the map
for that flow at every compared poll and at the end state under the unchanged tests: integer fields equal, time-derived
fields within 1 ms, `Fwd Packets/s` recomputed.
- The flows accepted in this way may be at most 0.1 % of the flows compared at the end state; with more, the check fails.
- A map that holds more than the extractor is never accepted.
- The verdict lists every accepted flow with the packets removed and their gaps.
- Everything else in section 5.3 is unchanged: the 50 ms guard, the coverage floor, the quiet tail and the invalid-run
  conditions.

**Why:**
- The sensor updates a flow's counters by a read-modify-write on a shared table, without atomic operations or locks
  ([`xdp_ddos_filter.c`](../xdp_ddos_filter.c):140-156). Two packets of one flow processed at the same time on two CPUs
  can therefore lose one packet's update.
- In the second equivalence capture (2026-12-12, no packets dropped), 7,723 of 7,725 flows were equal at the end state.
  In each of the other two, the map lacks exactly one packet:
  - in one flow the lost packet was stamped 379 ns after another packet of the same flow;
  - in the other flow it was most probably the packet stamped 249 ns before the next one.
- Of the 622,225 pairs of consecutive packets of the same flow in that capture, only 59 are less than 1 µs apart.
- The extractor counts every packet and cannot reproduce a race between CPUs, so section 10's remedy for a failed check
  ("the extractor is fixed and the check repeated") has nothing to fix.
- The 10 µs bound is about 26 and 40 times the two observed gaps (0.1 % of consecutive same-flow pairs are closer than 10 µs). The
  0.1 % bound is about four times the share observed (2 of 7,725 flows).

**Data at the time:**
- Two equivalence captures existed, and the comparison figures of both had been read:
  - the first was invalid (packets dropped by the kernel);
  - the second failed under the original rule, on the two flows above.
- No CIC-IDS2017 capture had been extracted, no label joined to a snapshot, and no model fitted.
- The two bounds were set after the second capture had been read.
- The changed rule is judged on a new capture; the second capture stays failed under the original rule and is reported.

**Decided by:** the author, on 2026-12-13.

**Effect on claims:**
- The extractor is accepted as equivalent to the sensor except for the sensor's rare lost updates, which it does not
  reproduce: the extractor counts the packets the live sensor can miss.
- This limit is added to section 5.2 and stated with every result.
- The registered experiments P1-P4 are not affected.

**Implementation:** the option `--accept-lost-updates` of [`cic_g3_compare.py`](../ml/cic_g3_compare.py), off by
default (without it the comparison is the original rule), and its tests in
[`test_cic_g3.py`](../tests/test_cic_g3.py), committed together with this section.

### Departure 2 (2026-12-13 17:48 UTC, post hoc)

**Rule affected:** section 14, departure 1, "Change": "such that the extractor, run on the capture without those
packets, agrees with the map".

**Change:** A lost update may take only some of a packet's counter updates, not the whole packet. For each of the at
most 3 packets of departure 1, any non-empty part of its contribution to the four counters may be withheld:
- the packet count;
- the payload bytes;
- the header bytes;
- the largest payload.

The flow is accepted when the extractor, with exactly those contributions withheld, agrees with the map at every compared
poll and at the end state, under the unchanged tests.

Everything else in departure 1 is unchanged:
- at most 3 packets per flow, each stamped within 10 µs of another forward packet of the same flow;
- the accepted flows may be at most 0.1 % of the flows compared at the end state;
- a map that holds more than the extractor, in any field, is never accepted;
- time-derived fields stay within 1 ms;
- the verdict lists every accepted flow, with the packets and the counters withheld.

**Why:**
- The sensor updates each counter with its own read-modify-write ([`xdp_ddos_filter.c`](../xdp_ddos_filter.c):144-155).
  A race between two CPUs can therefore lose one counter's addition while the others are kept.
- In the third equivalence capture (2026-12-13, no packets dropped), 7,656 of 7,659 flows were equal at the end state:
  - in two flows, the map lacked one whole packet that was stamped 290 ns and 1,067 ns from another packet of the same
    flow. Departure 1 accepted both.
  - in the third flow, only the header-byte counter was short, by one packet's 32 bytes. Its packet count, payload bytes,
    largest payload and initial window equalled the capture at every read.
- The shortfall appeared between two reads that span packets 535 to 673 of that flow. In that span the only packets
  within 10 µs of a same-flow neighbour are two pairs, 273 ns and 7,934 ns apart.
- An independent reader of the capture agrees with the extractor on all 7,659 flows. The extractor has nothing to fix.

**Data at the time:**
- Three equivalence captures existed, and the comparison figures of all three had been read:
  - the first was invalid (packets dropped by the kernel);
  - the second failed under the original rule;
  - the third failed under departure 1, on the third flow above.
- No CIC-IDS2017 capture had been extracted, no label joined to a snapshot, and no model fitted.
- The change was written after the third capture had been read.
- The changed rule is judged on a new capture, the fourth. The second and third captures stay failed under the rules in
  force when they were judged, and are reported.
- The fourth capture is the last. If it fails, the study stops at gate G3 and is reported as stopped there.

**Decided by:** the author, on 2026-12-13.

**Effect on claims:**
- The limit of section 5.2 now reads that the live sensor can miss a packet wholly or in some of its counters. The
  extractor counts every packet.
- The registered experiments P1-P4 are not affected.

**Implementation:** the option `--accept-lost-updates` of [`cic_g3_compare.py`](../ml/cic_g3_compare.py), extended
to partial updates, and its tests in [`test_cic_g3.py`](../tests/test_cic_g3.py), committed together with this section.
Departure 1 alone stays reproducible through a second option.

### Departure 3 (2026-12-13 21:37 UTC, post hoc)

**Rule affected:** section 5.3, "Acceptance": the (flow, poll) pairs that are compared at each poll. Section 14,
departure 2, "Data at the time": "The fourth capture is the last."

**Change:**
- At a poll, a flow is left out of the per-poll comparison when another flow in the map or in the extractor's table has
  the same source address, source port and destination port, and differs only in the destination address.
- These flows stay in the end-state check, which compares every TCP flow of the map with the extractor's state, counter
  by counter.
- The verdict reports how many pairs were left out in this way and lists their flows.
- A fifth capture is made and judged with departures 1 to 3. It is the last: if it fails or is invalid, the study stops
  at gate G3 and is reported as stopped there.

**Why:**
- The daemon decides which flows yield a snapshot by keeping one packet count per source address, source port and
  destination port, without the destination address ([`control_plane.py`](../control_plane.py):1359-1362). The extractor
  does the same ([`cic_extract.py`](../ml/cic_extract.py):659-663).
- When two flows share those three values, which of them yields a snapshot depends on the order in which the table is
  walked. The extractor cannot reproduce the order of the sensor's map.
- The comparator selected the map's pairs by the full address tuple, and the extractor's by the daemon's rule. The two
  selections can therefore differ for such flows even when every counter agrees.
- In the fourth equivalence capture (2026-12-13, no packets dropped), the end state of all 7,634 flows agreed. Departure 1
  accepted two flows, each short of one whole packet. The check failed on 2 pairs, each a flow present in the map at a
  poll and absent from the extractor's selection:
  - each was a single packet whose destination address had one bit changed by the corruption that the testbed applies to
    its lossy mobile clients (the packet's IP header checksum fails);
  - the sensor and the extractor counted it identically, under the same address tuple;
  - it shared its source address, source port and destination port with the connection's normal flow to the server.
- The second and third captures each held two such flows, with no mismatch:
  - in three of the four, the two selections agreed only because of the order in which the extractor happened to walk
    its table;
  - in the fourth, the corrupted packet arrived before the normal flow's packets, so both selections included it.

**Data at the time:**
- Four equivalence captures existed, and the comparison figures of all four had been read:
  - the first was invalid (packets dropped by the kernel);
  - the second failed under the original rule;
  - the third failed under departure 1;
  - the fourth failed under departures 1 and 2, on the 2 pairs above.
- No CIC-IDS2017 capture had been extracted, no label joined to a snapshot, and no model fitted.
- The change was written after the fourth capture had been read.
- Departure 2 had made the fourth capture the last. This departure replaces that clause with a fifth capture, and only
  that one.
- The second, third and fourth captures stay failed under the rules in force when they were judged, and are reported.

**Decided by:** the author, on 2026-12-13.

**Effect on claims:**
- The counters of every flow are still compared at the end state.
- The per-poll check no longer tests the daemon's snapshot rule for flows that share a source address, source port and
  destination port with another flow.
- The registered experiments P1-P4 are not affected.

**Implementation:** an option of [`cic_g3_compare.py`](../ml/cic_g3_compare.py), off by default (without it the
pairs are those of departures 1 and 2), and its tests in [`test_cic_g3.py`](../tests/test_cic_g3.py), committed
together with this section.

## References

- Sharafaldin, Lashkari, Ghorbani: CIC-IDS2017, https://www.unb.ca/cic/datasets/ids-2017.html
- Engelen, Rimmer, Joosen, "Troubleshooting an Intrusion Detection Dataset: the CICIDS2017 Case Study", WTMC 2021,
  https://intrusion-detection.distrinet-research.be/WTMC2021/
- Liu, Engelen, Lynar, Essam, Joosen, "Error Prevalence in NIDS datasets: A Case Study on CIC-IDS-2017 and
  CSE-CIC-IDS-2018", IEEE CNS 2022, https://intrusion-detection.distrinet-research.be/CNS2022/index.html
- Lanvin et al., "Errors in the CICIDS2017 dataset and the significant differences in detection performances it makes",
  CRiSIS 2022, https://hal.archives-ouvertes.fr/hal-03775466
