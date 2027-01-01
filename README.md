# gen-srsp-binder-protocol — `genring`

**Bind many machines into one concealed, encrypted ring. Databases and configurations in;
synchronized, attested, random-access data out.**

[![Status: prototype](https://img.shields.io/badge/status-prototype-orange)](#2-prototype-implications)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](#17-license)
[![C++20](https://img.shields.io/badge/C%2B%2B-20-blue)](#12-building-and-testing)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](#12-building-and-testing)
[![Schema: genring/v1](https://img.shields.io/badge/schema-genring%2Fv1-informational)](#5-the-three-tier-configuration-model)
[![gc ABI: 2](https://img.shields.io/badge/gc%20ABI-2-informational)](#10-gcgen-integration-matrix)
[![Platforms](https://img.shields.io/badge/platforms-linux%20verified%20%7C%20windows%20macos%20source-lightgrey)](#2-prototype-implications)
[![CI](https://github.com/amatarazzoconsulting/gen-srsp-binder-protocol/actions/workflows/ci.yml/badge.svg)](https://github.com/amatarazzoconsulting/gen-srsp-binder-protocol/actions)

> **Prototype.** The protocol kernel, the gcgen cipher factory, the YAML planner and the
> cipher-component adapter are real and partially verified by execution. The daemon,
> transport, cloud tier and fleet-lifecycle features are **design-stage**. Every feature in
> this document carries a status tag. Read [§2](#2-prototype-implications) before trusting
> anything here with data that matters. The CI badge activates when the workflow lands.

---

## Table of contents

1. [What this is](#1-what-this-is)
2. [Prototype implications](#2-prototype-implications)
3. [Ecosystem and separation of concerns](#3-ecosystem-and-separation-of-concerns)
4. [Architecture](#4-architecture)
5. [The three-tier configuration model](#5-the-three-tier-configuration-model)
6. [Databases, cloud availability, and the mapdb adaptor](#6-databases-cloud-availability-and-the-mapdb-adaptor)
7. [Security model](#7-security-model)
8. [Device lifecycle: attestation, wipe, repurpose, elevation, drivers](#8-device-lifecycle)
9. [Container objects, PRNG, interleaving, sockets](#9-container-objects-prng-interleaving-sockets)
10. [gcgen integration matrix](#10-gcgen-integration-matrix)
11. [Five examples, simple to complex](#11-five-examples-simple-to-complex)
12. [Building and testing](#12-building-and-testing)
13. [Command reference](#13-command-reference)
14. [Repository layout](#14-repository-layout)
15. [Glossary — every term defined](#15-glossary)
16. [Roadmap](#16-roadmap)
17. [License](#17-license)

---

## 1. What this is

`genring` is the **binder**: a service component you run on each machine that binds a set of
computers into a *secure ring* — a group that shares encrypted databases, configuration and
files without any member (or eavesdropper) knowing where all the data lives.

You describe the ring once, in a YAML file (`ring.yaml`, schema `genring/v1`). The planner
validates it, drives **gcgen** (from the separate [`gen_cipher`](https://github.com/amatarazzoconsulting/gen_cipher)
repository) to generate the cipher component, seals the design with **gcpack**, and emits a
deterministic build plan plus a component manifest. The `ringd` daemon on each machine then
keeps the ring alive: membership, consensus, epoch rotation, placement, sync, attestation.

**What it does**

| Capability | Description | Status |
| --- | --- | --- |
| SRSP protocol kernel | 9-state lifecycle, 3-step handshake, epoch key rotation, quorum consensus, lease locks, versioned KV store, hash-chained audit log | ✅ implemented |
| YAML ring definition | `genring/v1`, three-tier options, typed errors, deterministic `ring.lock.json` plan | ✅ verified (12/12 tests) |
| gcgen cipher factory | One generated component, two lanes: bulk = ChaCha20-Poly1305 terminal, control = 13-op genetic pool | ✅ gcgen emit verified |
| SRC2 envelope | Authenticated framing over the component: length + chunk + **lane byte** + HMAC-SHA256 tag (43 bytes overhead) | 🧪 mock-verified (15/15) |
| Concealed placement | Keyed rendezvous hashing, keyed chunk names, chaff decoys, hidden manifests | 📐 design |
| Databases | Typed databases (config, documents, timeseries, vault, cache) over the KV/object layers | 📐 design |
| Cloud availability | Every client can reach every database through anchors; **no client stores everything**; local cache absorbs the latency | 📐 design |
| mapdb adaptor | Ring databases exposed as `gen_data_component` mapdb tables → GenContainer → specific-browser apps | 📐 design |
| Boot attestation | Cloud authenticates device authenticity **every boot and in real time**; reject → sync-then-wipe → repurpose | 📐 design |
| Ring elevation | Promote nodes observer → member → voter → anchor; cipher-suite elevation via recalibration | 📐 design |
| Driver packs | Signed driver bundles fetched from the ring vault, hash-pinned, consumed by gen_kernel or hotplug | 📐 design |
| Subscription trust | System-controlled passwords + electronic passwords, localized file spinlocks, protected local store, pairwise trust upkeep | 📐 design |
| Container-object sync | Bit-packed containers with window locks, PRNG-randomized interleaving across selected machines, gcgen socket transport | 📐 design |
| Recalibration | Regenerate the cipher component (gcgen), reseal (gcpack), redistribute pinned, re-wrap under a sliding epoch window | 📐 orchestration design; epoch machinery ✅ |
| Multi-OS/device profiles | Full service, embedded router relay, mobile privatized node, boot agent, adaptor — one factory, many targets | 📐 design |

**What it is not:** not a reviewed cryptosystem, not a general-purpose cloud, not a
replacement for a compositor or an OS. It is the storage/trust binder inside the
`gen_*` operating-system pipeline.

---

## 2. Prototype implications

Status legend used everywhere in this document:

| Tag | Meaning |
| --- | --- |
| ✅ | Implemented and verified by execution (tests run, tool output inspected) |
| 🧪 | Verified against a **mock** stand-in; real integration still pending |
| 📐 | Design in this document; code does not exist yet |
| ⚠️ | Known gap or hazard in the current tree |

**Verified so far**

- SRSP kernel modules compile and demo (`make -s all`, `./bin/demo`, `./bin/teaching`). ✅
- `gcgen --input factory/cipher.yaml --emit-only` succeeds: component sources, C header,
  **hash-pinning loader** (dual pins, memfd on Linux, Windows path, ABI-2 negotiation),
  tests, CMake. ✅
- `genring lint --strict --check-files` and `genring plan` pass on the sample ring;
  12/12 loader unit tests; plan output is deterministic. ✅
- SRC2 adapter: 15/15 checks (round-trip, tamper, wrong key, wrong AAD, **cross-lane
  rejection**, empty input, missing library, pin mismatch) — against a mock gc-ABI
  component, because the verification host had no C++20 compiler. 🧪

**Implications you must accept while it is a prototype**

1. ⚠️ **`make test` passes vacuously.** The Makefile globs `tests/` and `benchmarks/`;
   neither directory exists. Restore them before believing any green.
2. ⚠️ **The vendored `src/genetic_cipher.hpp` (182 KB) is stale** and still present. The
   adapter in `prototype1_gen_srsp_server.md` replaces it; delete the vendored header only
   after the real component build passes on a C++20 host.
3. ⚠️ **Transport is in-process.** No sockets yet; `bytes_on_wire` counts frames, not
   packets. The gcgen socket extension (§9) is the intended fix.
4. ⚠️ **The store is RAM-only**; persistence via audit-log WAL is designed, not built.
5. ⚠️ **One session per endpoint** in the kernel; a per-peer session table is required
   before multi-node transport.
6. ⚠️ **The genetic lane is a permutation pipeline + HMAC, not a reviewed AEAD.** Bulk
   data therefore rides the ChaCha20-Poly1305 terminal; the genetic lane carries small
   control frames only (~1.3 MB/s/core).
7. ⚠️ **Wipe is irreversible.** The attestation/wipe design (§8) is fail-*locked* by
   default; fail-*wiped* requires explicit Tier-3 opt-in, quorum signatures and a grace
   window. Do not enable it on machines you care about until it is audited.
8. ⚠️ Windows/macOS component builds are source-complete but unvalidated; only Linux
   x86_64 has execution evidence.
9. ⚠️ Housekeeping: the repo rename dropped `LICENSE` (this README declares MIT — restore
   the file), and README learning links must point at `docs/`, not `learn/`.

---

## 3. Ecosystem and separation of concerns

`gen_cipher` stays **separate on purpose**: the cipher factory is already complex, and the
binder will be complex too. The binder never links `genetic_cipher.hpp` directly — it links
only the **generated component's C ABI** through the emitted, hash-pinned loader.

| Repository | Role in this system |
| --- | --- |
| [`gen_cipher`](https://github.com/amatarazzoconsulting/gen_cipher) | Cipher factory: `genetic_cipher.hpp`, `genetic_prng.hpp`, `gcgen.py` (component generator), `gcdef_pack.py` (`gcpack`: seal/unseal definitions). Owns all cryptography code. |
| [`gen-srsp-binder-protocol`](https://github.com/amatarazzoconsulting/gen-srsp-binder-protocol) | This repo: SRSP kernel, `genring` planner, `ringd`/`ringctl`, adaptors, lifecycle policy. Owns distribution, storage, trust. |
| [`gen_studio`](https://github.com/amatarazzoconsulting/gen_studio) | Visual design studio: draws the ring (nodes, databases, tiers, policies) and **exports `ring.yaml`**; imports `ring.lock.json` to show what will be built. |
| [`gen_kernel`](https://github.com/amatarazzoconsulting/gen_kernel) | OS image factory: consumes the plan's boot artifacts (attestation hook, service unit, driver packs) in its image stage; produces the bootable image whose initramfs runs the boot agent. |
| [`gen_desktop`](https://github.com/amatarazzoconsulting/gen_desktop) | Desktop/app factory (cppux + CXScript): specific-browser applications read ring databases through the mapdb adaptor (`lib::ring`). |
| [`gen_data_component`](https://github.com/amatarazzoconsulting/gen_data_component) | Data-component factory: the **mapdb adaptor** lives here as a generated component; GenContainer presents ring tables to every consumer. |

```
gen_studio ──exports──▶ ring.yaml ──genring plan──▶ ring.lock.json + components.json
                              │                          │
gen_cipher (gcgen/gcpack) ◀───┘ factory commands         ├─▶ gen_kernel image stage
                              │                          ├─▶ gen_desktop app builds
                              ▼                          └─▶ gen_data_component adaptor
                    libgenring_cipher.so (pinned, sealed)
                              │
                        ringd on every machine  ◀── ringctl / cloud anchors
```

---

## 4. Architecture

### 4.1 Planes

```
┌────────────────────────── MANAGEMENT PLANE ──────────────────────────┐
│ ringctl CLI · gen_studio · CXScript lib::ring · cloud admin console   │
│ init/join/leave · elevate · recalibrate · attest verdicts · drivers   │
├────────────────────────── CONTROL PLANE ─────────────────────────────┤
│ SRSP kernel: state machine · handshake · epochs · consensus · leases  │
│ membership KV · audit log (WAL) · trust upkeep · subscription gate    │
│ frames: SRC2 / control lane (genetic pool)                            │
├────────────────────────── DATA PLANE ────────────────────────────────┤
│ object layer: manifests · chunks · range I/O · chaff · keyed names    │
│ container objects: bit packing · window locks · PRNG interleave       │
│ frames: SRC2 / bulk lane (ChaCha20-Poly1305) · gcgen socket transport │
├────────────────────────── FACTORY (build time) ──────────────────────┤
│ gcgen: component + loader + PRNG + socket ext · gcpack: sealed design │
│ genring plan: ring.lock.json · components.json · boot artifacts       │
└──────────────────────────────────────────────────────────────────────┘
```

### 4.2 Component taxonomy (what the plan emits)

`genring plan` writes `components.json` identifying every integrable component, its profile,
and its OS/arch matrix — this is the "output that identifies multiple types of components":

| Component | Kind | Purpose | Targets |
| --- | --- | --- | --- |
| `ring-cipher` | gcgen shared lib | Both lanes, PRNG, socket ext; hash-pinned loader | linux/win/mac × x86_64/arm64 |
| `ringd` | service | Full node: all planes, local storage | linux (win/mac source) |
| `ringctl` | CLI | Management verbs over the control socket | same as ringd |
| `libringsdk` | client lib | Embed in apps: open databases, range reads, watches | all desktop OSes |
| `ring-router` | relay service | **Store-and-forward only**: passes sealed containers to routes; holds no plaintext, no keys beyond transport | embedded linux (mips/arm) |
| `ring-mobile` | privatized node | Phone profile: private namespace, selective sync, no full replication | android/ios (planned) |
| `ring-boot` | initramfs agent | Boot attestation, sync-then-wipe, repurpose offer | linux (gen_kernel hook) |
| `ring-mapdb` | adaptor | Ring databases as mapdb tables (gen_data_component) | all desktop OSes |
| `ring-drivers` | signed packs | Driver bundles in the vault, hash-pinned | per gen_kernel arch |

### 4.3 Data flow (client → cloud)

```
app / memory source (GenContainer table, mapdb, file)
   → container object: bit-pack into width-N containers (fast, memory-hungry)
   → window locks: bounded parallel windows over the container
   → PRNG interleave schedule (component-owned, epoch-seeded):
       split bit-runs across HRW-selected target nodes + chaff lanes
   → SRC2 seal per fragment (bulk lane) → gcgen socket frames
   → targets store opaque keyed-name blobs; manifest (encrypted) records the map
   → any client reads back: manifest → fetch only needed chunks → reassemble
```

### 4.4 Expansion points (deliberate seams)

1. **Database types** — a type is a policy bundle (replication, retention, lane, consensus
   requirement) over the same KV/object engine; add types without touching the kernel.
2. **Placement strategies** — `rendezvous` today; the interface takes `(chunk_id, roster,
   placement_key)` so weighted/capacity-aware strategies drop in.
3. **Lanes** — any gcgen cipher/pool can become a lane; suite elevation is a recalibration.
4. **Transport adapters** — the kernel's injected transport interface; TCP/UDP shim first,
   gcgen socket extension second, QUIC/relay later.
5. **Component profiles** — router/mobile/boot are the same service compiled with feature
   gates; new device classes are new profiles, not forks.
6. **Attestation verifiers** — boot quote format is pluggable (measured-boot hash today;
   TPM quotes later).
7. **Adaptor dialects** — mapdb first; Universal DB / WebTableSystem facades follow the
   same GenContainer contract.

---

## 5. The three-tier configuration model

All `ring.yaml` options live in **exactly three tiers**. A Tier-1-only file is a complete,
lintable ring; defaults fill the rest. Higher tiers add control, never requirements.

| Tier | Name | Rule |
| --- | --- | --- |
| **1** | **Core** | Required identity: who the ring is, which machines, which cipher factory. Nothing else needed. |
| **2** | **Operations** | Recommended policy: quorum, membership, transport, placement, objects, databases, service, cloud, recalibration. Every key has a safe default. |
| **3** | **Expert** | Opt-in power: concealment, interleaving, attestation/wipe/repurpose, drivers, elevation, subscription, protected store, component matrix. Strict-validated; hazardous keys need explicit confirmation values. |

`genring lint` reports which tiers a file uses; `--strict` promotes warnings to errors.

### Tier 1 — Core (required)

| Key | Meaning |
| --- | --- |
| `apiVersion` | Must be `genring/v1`. |
| `kind` | Must be `secure_ring`. |
| `metadata.name` | Ring name, lowercase kebab-case, 2–63 chars. |
| `cipher_factory.definition` | Path to the gcgen factory YAML (in `gen_cipher` v4 schema). |
| `nodes[].id` | Node id, kebab-case, unique. |
| `nodes[].address` | IP or DNS name. |
| `nodes[].storage.path` | Absolute local state path. |
| `nodes[].storage.capacity_gb` | Positive budget. |

### Tier 2 — Operations (defaults shown)

| Key | Default | Meaning |
| --- | --- | --- |
| `ring.quorum` | `majority` | `majority` or an integer 1..N. |
| `ring.membership` | `invite` | `invite`, `quorum_vote`, or `open` (dev-only, warns). |
| `ring.transport.tcp_port` | `7443` | Reliable channel: handshake, consensus, chunks. |
| `ring.transport.udp_gossip_port` | `7444` | Gossip discovery, heartbeats, lease notices. |
| `ring.transport.heartbeat_ms` | `2000` | Feeds the state machine's guards; <250 warns. |
| `placement.strategy` | `rendezvous` | Keyed HRW placement. |
| `placement.replicas` | `min(3, N)` | Copies per chunk; < quorum warns. |
| `objects.chunk_size` | `1MiB` | Power of two, 4KiB–64MiB; random-access granularity. |
| `objects.bulk_lane` | `chacha_aead` | Data-plane cipher. |
| `objects.control_lane` | `genetic` | Control-plane cipher. |
| `databases[]` | one `config` DB | Typed databases (§6). 📐 |
| `cloud.anchors` | none | Nodes with public endpoints for remote clients. 📐 |
| `cloud.cache_mb` | `512` | Local read cache per client. 📐 |
| `cipher_factory.seal.gcpack` | `true` | Seal the factory definition with gcpack. |
| `cipher_factory.recalibrate.policy` | `sliding_window` | `fixed_epoch`, `time_based`, `sliding_window`. |
| `cipher_factory.recalibrate.overlap_epochs` | `2` | Acceptance window for skew (1..8). |
| `cipher_factory.recalibrate.rotate_after_ops` | none | Ops trigger; no trigger set → warns. |
| `cipher_factory.recalibrate.on_membership_change` | `true` | Join/leave forces epoch advance. |
| `service.user/state_dir/control_socket` | `genring`, `/var/lib/gen-ring`, `/run/gen-ring/control.sock` | Daemon identity; absolute paths enforced. |
| `service.systemd.enabled` | `true` | Emit the unit for gen_kernel. |

### Tier 3 — Expert (opt-in)

| Key | Meaning |
| --- | --- |
| `placement.conceal.keyed_names` | On-disk names are keyed hashes; listings reveal nothing. |
| `placement.conceal.chaff_ratio` | 0.0–0.9 decoy fraction; requires keyed names. |
| `placement.conceal.hide_manifest` | Manifests are themselves encrypted, placed objects. |
| `interleave.enabled` / `interleave.targets` | Container-object interleaving across selected nodes (§9). 📐 |
| `interleave.window_mb` | Memory cap for container windows (containers are fast but memory-hungry). 📐 |
| `attestation.mode` | `every_boot` + `realtime_ms` heartbeat re-auth. 📐 |
| `attestation.on_reject` | `lock` (default), `sync_then_wipe`, `wipe`. Hazard values require `wipe.confirm: quorum_and_grace`. 📐 |
| `attestation.sync_budget_s` | Max seconds to upload unsynced data before wipe. 📐 |
| `attestation.repurpose` | `offer` — after wipe, present as a blank node for re-adoption. 📐 |
| `drivers.packs[]` | Signed driver bundles in the vault (§8.5). 📐 |
| `elevation.ladder` | `observer → member → voter → anchor` (§8.4). 📐 |
| `subscription.provider` | Who controls passwords/electronic passwords (§7.4). 📐 |
| `subscription.upkeep_ttl_s` | Pairwise trust record lifetime. 📐 |
| `protected.path` | Encrypted local store for keys, locks, upkeep (§7.5). 📐 |
| `components.profiles[]` | Which component profiles to emit (§4.2). 📐 |

---

## 6. Databases, cloud availability, and the mapdb adaptor

### 6.1 Database types

A *database* here is a named, typed policy bundle over the versioned KV store and the
chunked object layer. All types share consensus, epochs, audit and watches.

| Type | Built for | Replication default | Notes |
| --- | --- | --- | --- |
| `config` | Settings, feature flags, roster, membership | **full** (every voter) | Small, quorum-committed, watch-heavy. |
| `documents` | Structured records, project files | partial (replicas) | Versioned objects; random access by range. |
| `timeseries` | Telemetry, metrics, logs | partial, segment-based | Append-only segments; retention policy. |
| `vault` | Files/blobs from the filesystem | partial + conceal | Chunked, keyed names, chaff; the interleaving source. |
| `cache` | Derived/ephemeral data | none (local) | Never consensus-committed; safe to lose. |

### 6.2 Cloud availability without full storage

**Every client can reach every database; no client stores everything.** Anchors are ring
members with public endpoints (`cloud.anchors`). A client connects to any anchor, resolves
the encrypted manifest, and fetches only the chunks it needs from their HRW owners.

The trade-off is stated plainly: **remote access is slower** — a range read may fan out to
several machines over WAN. Mitigations, in order: local `cache` database, `cloud.cache_mb`
read cache, prefetch on watch events, and placing hot chunks near anchors via labels.
Correctness never depends on the cache: manifests are consensus-committed and versioned.

### 6.3 The mapdb adaptor and specific browsers

`ring-mapdb` (generated in `gen_data_component`) connects to `ringd`'s control socket and
exposes ring databases as **mapdb tables**. GenContainer then presents those tables to any
consumer — including cppux apps from `gen_desktop`. That is the path for **specific
browsers**: purpose-built applications that browse one database with domain logic, rather
than a generic file manager.

```yaml
# gen_data_component definition (adaptor side)
component: ring-mapdb
source:
  kind: mapdb
  endpoint: unix:/run/gen-ring/control.sock
  database: documents
  table: projects
```

```text
# CXScript in a gen_desktop specific browser (design)
db = lib.ring.open("documents")
visit db.scan("projects/") as row:
    ui.label(row.name)
```

---

## 7. Security model

### 7.1 Two lanes, one component

All cryptography is generated by gcgen into **one sealed component**: the **bulk lane**
(default pipeline, `chacha_aead` terminal — a real, self-contained AEAD) and the **control
lane** (pool 0, single member, 13-op genetic permutation; deterministic because
`run: [1,1]`). gcgen constraints respected: terminals cannot be pool members; `word_mix`
needs width ≥ 32 (the factory uses `avalanche` instead).

### 7.2 SRC2 envelope

`"SRC2" | u32 plain length | u16 chunk | u8 lane | ciphertext | 32-byte HMAC-SHA256 tag`.
The tag binds header + associated data + ciphertext; the **lane byte is authenticated**
(the prototype's test suite caught cross-lane acceptance under SRC1 — SRC2 fixes it).
Overhead: 43 bytes. Subkeys are domain-separated HMACs of the ring key
(`genring/pw`, `genring/ep`, `genring/seed`, `genring/mac`); the raw key never enters the
component.

### 7.3 Epochs and recalibration

Keys are *derived* per epoch from the master, never stored. A sliding window accepts peers
slightly behind. Recalibration = consensus proposal → gcgen regeneration (new pipeline
and/or seed) → gcpack reseal → pinned redistribution → lazy re-wrap → `revoke(old_epoch)` →
the state machine's `sealed → probing (epoch_advanced)` edge. Membership changes force an
advance so new nodes never see pre-join traffic keys.

### 7.4 Subscription: passwords and electronic passwords 📐

The **system**, not the user, controls both secrets:

- The **password** identifies the subscription principal (device or account) and is
  rotated by the provider on the epoch schedule.
- The **electronic password (EP)** is derived at runtime from the password **plus the
  localized-spinlock vector** over the protected files: each file's lock resource id,
  lock version and lease expiry are mixed into the EP input. A device that has lost its
  leases — crashed holder, expired upkeep, tampered lock state — derives a *different* EP
  and simply cannot open subscription-gated data. No revocation list needed; the
  cryptography enforces the subscription.

Every client performs this **security check** before any database operation: verify
component pins → verify epoch window → verify localized locks → derive EP → open.

### 7.5 Protected store and trust upkeep 📐

Secrets, lock state and upkeep records live in the **protected store** (`protected.path`):
a local encrypted filesystem region (vault lane), measured at boot, never synced.
**Trust upkeep** is the pairwise status contract between two data points: A and B exchange
signed, epoch-bound heartbeat attestations; each stores the other's record with a TTL
(`subscription.upkeep_ttl_s`). Expiry degrades trust (node demoted toward observer, access
re-auth required) — trust is maintained work, not a one-time grant.

---

## 8. Device lifecycle

### 8.1 Boot attestation (every boot, real time) 📐

`ring-boot` runs inside the gen_kernel initramfs, before the root filesystem is unlocked:

1. Build a **quote**: device identity signature + measured-boot hash + current epoch +
   upkeep status.
2. Send to any anchor; the ring's verdict is **quorum-signed** (not one server's opinion).
3. `accept` → unseal the protected store, continue boot; real-time re-attestation every
   `attestation.realtime_ms` keeps the session alive.
4. `reject` → the policy below. **Partition is not rejection**: unreachable anchors mean
   `lock` (degraded, local data sealed), never wipe.

### 8.2 Sync-then-wipe 📐

On an explicit, quorum-signed reject with `on_reject: sync_then_wipe`:

1. **Sync first, best effort**: upload unsynced audit segments and vault chunks (diff vs
   the ring's manifests) within `sync_budget_s`.
2. **Cryptographic erase**: revoke all epochs, destroy the protected-store master — data
   becomes unreadable immediately.
3. Optional block overwrite for flash/HDD hygiene.
4. Wipe executes only on a **two-signature authorization** (ring quorum + provider key)
   after a grace window; a compile-time dev override disables it entirely.

### 8.3 Repurpose 📐

After wipe, with `attestation.repurpose: offer`, the device reboots into a blank-node
mode: fresh identity key, no data, `observer` role. An administrator approves re-adoption
(network-controlled), the node rejoins via the normal invite flow, and syncs only what its
new role permits. Old data is gone; old identity is revoked.

### 8.4 Ring elevation 📐

Roles form a ladder: **observer → member → voter → anchor**. `ringctl elevate --node X
--to voter` is a consensus proposal gated by the subscription check; elevation grants
quorum votes, placement eligibility and management rights. *Cipher-suite elevation* is the
other meaning: recalibrate to a stronger factory (e.g., add a PQC terminal to the bulk
pipeline) under the same sliding-window machinery.

### 8.5 Driver packs 📐

Drivers ship as **signed packs in the vault**: manifest + blobs, hash-pinned like cipher
components. gen_kernel consumes them at image build; a running device may fetch a pack for
hotplug hardware only while attested and at sufficient elevation. Verification reuses the
gcgen loader's pin discipline — no unsigned code path exists.

### 8.6 Mapping to the existing state machine ✅

`boot → probing → joining → syncing → active` already encodes this lifecycle; attestation
feeds `integrity_ok`, gossip feeds `peers_seen/quorum_met/quorum_lost`, wipe/repurpose map
to `draining → sealed → probing (epoch_advanced)`. The guards exist; the network inputs
are what the daemon adds.

---

## 9. Container objects, PRNG, interleaving, sockets

**Container objects** (from `gen_cipher`'s `genetic_cipher.hpp`) operate on data **in bits**
at arbitrary widths — very fast, but memory-hungry — and expose a **window** mechanism that
manages data locks for parallel operation. The service uses them as the sync unit between
a **memory source** (a GenContainer table, a mapdb, a file) and **selected computers**:

1. Pack source data into width-N containers; bound memory with `interleave.window_mb`
   windows (each window is a lockable parallel region).
2. The **PRNG lives inside the generated C++ service component** (`prng:
   CryptographicPRNG` in the factory) — application code never instantiates a PRNG. The
   component is seeded per epoch through `gc_set_seed`.
3. The component computes a **keyed interleave schedule**: a PRNG permutation that splits
   bit-runs across the HRW-selected target set, interleaved with chaff runs. Only ring
   members can reassemble; each target holds opaque fragments.
4. Fragments are SRC2-sealed (bulk lane) and shipped over the **gcgen socket mechanism**:
   a `ring_socket` C++ extension adapter generated into the same component, so framing,
   sealing and transport all live behind one pinned ABI. 📐 (extension adapter is the
   planned seam; the prototype transport is in-process).

This is the client→cloud path for **all types of data from the filesystem vault**, in bit
configurations, with randomized placement per epoch.

---

## 10. gcgen integration matrix

Every aspect of the communication protocol is generated, not hand-linked:

| Protocol aspect | Mechanism | Where generated | Status |
| --- | --- | --- | --- |
| Bulk confidentiality+integrity | `chacha_aead` terminal (default pipeline) | component core | ✅ emit |
| Control confidentiality | 13-op genetic pool, single member, `run: [1,1]` | pool 0 | ✅ emit |
| Frame integrity + lane binding | SRC2 HMAC envelope | service adapter | 🧪 15/15 |
| Key schedule | domain-separated HMAC subkeys → `gc_set_password/ep/seed` | adapter + ABI | 🧪 |
| PRNG | `CryptographicPRNG`, epoch-seeded, component-owned | factory `prng:` | ✅ emit |
| Loader integrity | dual hash pins, memfd (Linux), ABI-2 negotiation | emitted `*_loader.hpp` | ✅ emit |
| Design secrecy | `gcpack pack --encrypt` + bootstrap lib | gcpack | ✅ tool |
| Sockets | `ring_socket` cpp-ext adapter | factory `extensions:` | 📐 |
| Container interleave | window locks + keyed PRNG schedule | component + service | 📐 |
| Handshake/session over lanes | SRSP kernel wired to SRC2 | service | 📐 wiring |
| Recalibration | regen → reseal → repin → sliding re-wrap → revoke | orchestrator | 📐 |
| Suite elevation (PQC) | add `pqc` terminal to bulk pipeline (never inside a pool) | factory edit + recalibrate | 📐 |

---

## 11. Five examples, simple to complex

All examples assume: `gen_cipher` cloned as a sibling, `gcgen`/`gcpack` on PATH, this repo
built with `make -s all`. Status tags mark what runs today.

### Example 1 — Bench ring (Tier 1): build SRSP + the cipher component ✅🧪

*Goal: prove the toolchain end to end on one machine; store a config key.*

```yaml
# ring.yaml — Tier 1 only: a complete, lintable ring
apiVersion: genring/v1
kind: secure_ring
metadata: {name: bench-ring}
cipher_factory: {definition: factory/cipher.yaml}
nodes:
  - id: solo
    address: 127.0.0.1
    storage: {path: /var/lib/gen-ring, capacity_gb: 5}
```

```sh
make -s all                                   # SRSP kernel: demo + teaching ✅
gcgen --input factory/cipher.yaml --build --run-tests   # real component (C++20 host) 📐→✅
genring lint ring.yaml --strict --check-files # OK (1 node) ✅
genring plan ring.yaml --out build            # ring.lock.json + components.json ✅
ringctl init -f ring.yaml                     # 📐 daemon milestone
ringctl put config/mode '"bench"'             # 📐
ringctl get config/mode                       # 📐
```

*Proves:* factory → pinned component → plan. Today the adapter suite (15/15 🧪) stands in
for the daemon steps.

### Example 2 — Workshop ring (Tiers 1+2): three machines, one config + vault ✅📐

*Goal: dynamic membership and shared files with random access.*

```yaml
apiVersion: genring/v1
kind: secure_ring
metadata: {name: lab-ring}
cipher_factory:
  definition: factory/cipher.yaml
  recalibrate: {policy: sliding_window, overlap_epochs: 2,
                rotate_after_ops: 100000, on_membership_change: true}
ring: {quorum: majority, membership: invite,
       transport: {tcp_port: 7443, udp_gossip_port: 7444}}
nodes:
  - {id: alpha, address: 10.0.0.11, storage: {path: /var/lib/gen-ring, capacity_gb: 200}}
  - {id: beta,  address: 10.0.0.12, storage: {path: /var/lib/gen-ring, capacity_gb: 200}}
  - {id: gamma, address: 10.0.0.13, storage: {path: /var/lib/gen-ring, capacity_gb: 100}}
placement: {strategy: rendezvous, replicas: 3}
objects: {chunk_size: 1MiB}
```

```sh
ringctl init -f ring.yaml                     # on alpha; prints invite tokens 📐
ringctl join --token <t> --address 10.0.0.12  # on beta: handshake→consensus→epoch advance 📐
ringctl status                                # roster, quorum, epoch, leases 📐
ringctl vault put ./manual.pdf docs/manual.pdf
ringctl vault read docs/manual.pdf --offset 1048576 --length 4096   # range read: 1 chunk 📐
```

*Proves:* membership is a consensus-backed KV key, not a C++ call; reads touch only the
chunks they need.

### Example 3 — Multi-database service (Tier 2): typed databases + cloud + browser 📐

*Goal: one service maintaining several databases, reachable from anywhere, browsable by a
purpose-built app.*

```yaml
# …Example 2 core, plus:
databases:
  - {name: fleet-config, type: config, replication: full}
  - {name: documents,   type: documents, replicas: 3}
  - {name: telemetry,   type: timeseries, retention: 30d}
  - {name: vault,       type: vault, conceal: true}
cloud: {anchors: [alpha], endpoint: ring.example.net:7443, cache_mb: 512}
```

```sh
ringctl db ls                                 # fleet-config documents telemetry vault 📐
ringctl db put telemetry cpu/load 0.42        # append segment 📐
# gen_data_component builds ring-mapdb against documents/projects;
# gen_desktop builds the "projects browser" app:
gen-desktop build --input projects-browser.yaml --out build   # lib::ring via mapdb 📐
```

*Proves:* clients reach all databases through anchors while storing only their working
set + cache; the slower remote path is absorbed by cache and prefetch; the specific
browser is just a cppux app over a mapdb table.

### Example 4 — Managed fleet (Tier 3): attestation, wipe, repurpose, drivers, elevation 📐

*Goal: gen_kernel images whose devices authenticate to the cloud every boot and in real
time, with network-controlled lifecycle.*

```yaml
# …Example 3 core, plus Tier 3:
attestation:
  mode: every_boot
  realtime_ms: 15000
  on_reject: sync_then_wipe
  sync_budget_s: 120
  repurpose: offer
  wipe: {confirm: quorum_and_grace, grace_s: 300}
drivers:
  packs: [nic-intel-i226, gpu-mesa-panfrost]
elevation: {ladder: [observer, member, voter, anchor]}
subscription: {provider: fleet-admin, upkeep_ttl_s: 900}
protected: {path: /var/lib/gen-ring/protected}
components: {profiles: [ringd, ring-boot, ring-drivers]}
```

```sh
genring plan ring.yaml --boot --out build     # + initramfs hook, unit, driver manifests 📐
# gen_kernel image stage consumes build/: attestation hook runs before root unlock
ringctl attest status --node kiosk-7          # quote, verdict, upkeep TTLs 📐
ringctl elevate --node kiosk-7 --to voter     # consensus + subscription gate 📐
ringctl drivers fetch nic-intel-i226          # pinned pack, attested device only 📐
# on quorum-signed reject: sync ≤120s → crypto-erase → repurpose offer 📐
```

*Proves:* the boot chain, wipe and repurpose are ring policy — quorum-signed, grace-gated,
partition-safe — not a single server's kill switch.

### Example 5 — The conglomerate (Tier 3, heterogeneous): studio-designed, interleaved, multi-OS 📐

*Goal: everything together — desktops, an embedded router, phones with privatized
databases, container-object sync, recalibration, audit proofs.*

```yaml
# exported by gen_studio
apiVersion: genring/v1
kind: secure_ring
metadata: {name: studio-ring}
cipher_factory:
  definition: factory/cipher.yaml
  seal: {gcpack: true, bootstrap_lib: libgc_boot.so, hash_pin: true}
  recalibrate: {policy: sliding_window, overlap_epochs: 2, on_membership_change: true}
ring: {quorum: majority, membership: quorum_vote}
nodes:
  - {id: atlas, address: 10.0.0.2, labels: {role: anchor, os: linux},
     storage: {path: /var/lib/gen-ring, capacity_gb: 500}}
  - {id: desk-win, address: 10.0.0.3, labels: {role: worker, os: windows},
     storage: {path: 'C:/gen-ring', capacity_gb: 200}}
  - {id: shed-mac, address: 10.0.0.4, labels: {role: worker, os: macos},
     storage: {path: /var/lib/gen-ring, capacity_gb: 200}}
  - {id: relay-1, address: 10.0.0.9, labels: {role: router, profile: ring-router},
     storage: {path: /var/lib/gen-ring, capacity_gb: 8}}
  - {id: phone-1, address: 10.0.0.20, labels: {role: mobile, profile: ring-mobile},
     storage: {path: /data/gen-ring, capacity_gb: 16}}
placement:
  strategy: rendezvous
  replicas: 3
  conceal: {keyed_names: true, chaff_ratio: 0.10, hide_manifest: true}
interleave: {enabled: true, targets: [atlas, desk-win, shed-mac], window_mb: 256}
databases:
  - {name: fleet-config, type: config, replication: full}
  - {name: vault, type: vault, conceal: true}
  - {name: phone-1-private, type: vault, owner: phone-1, replication: partial}
cloud: {anchors: [atlas], cache_mb: 1024}
attestation: {mode: every_boot, realtime_ms: 15000, on_reject: lock, repurpose: offer}
subscription: {provider: studio-admin, upkeep_ttl_s: 900}
protected: {path: /var/lib/gen-ring/protected}
components: {profiles: [ringd, ring-router, ring-mobile, ring-boot, ring-mapdb, ring-drivers]}
```

```sh
genring plan ring.yaml --out build            # components.json: per-OS/arch matrix 📐
ringctl sync vault --source mapdb:projects --targets atlas,desk-win,shed-mac
#   container pack → window locks → PRNG interleave + chaff → SRC2 → gcgen sockets 📐
ringctl recalibrate                           # regen→reseal→repin→re-wrap→revoke 📐
ringctl audit prove --record 4821             # Merkle inclusion proof to any replica 📐
ringctl db ls --node phone-1                  # privatized namespace + selective sync 📐
```

*Proves:* the router forwards sealed containers without plaintext; the phone keeps a
privatized database that syncs selectively; one factory yields every profile; the audit
chain lets a replica prove history without shipping it.

---

## 12. Building and testing

```sh
# 1. SRSP kernel (this repo)
make -s all            # bin/demo, bin/teaching ✅  (tests/ + benchmarks/ must be restored ⚠️)

# 2. Cipher component (gen_cipher toolchain, C++20 host)
gcgen --input factory/cipher.yaml --build --run-tests
gcpack pack factory/cipher.yaml --encrypt --bootstrap-lib libgc_boot.so

# 3. Planner (stdlib + PyYAML; no jsonschema dependency)
genring lint ring.yaml --strict --check-files
genring plan ring.yaml --out build

# 4. Adapter verification (prototype record: prototype1_gen_srsp_server.md)
#    15/15 against the mock gc-ABI component; re-run against the real component
#    once step 2 passes on your host.
```

Requirements: g++/clang with C++20 (`<bit>`, `<span>`, coroutines), Python ≥ 3.11 + PyYAML
for the planner, make. No third-party C++ libraries.

---

## 13. Command reference

| Command | Purpose | Status |
| --- | --- | --- |
| `genring lint ring.yaml [--strict] [--check-files]` | Validate; typed errors (E1xx input, E2xx definition, E24x placement, E26x factory, E310 sizes) | ✅ |
| `genring plan ring.yaml [--out DIR] [--boot]` | Deterministic `ring.lock.json`, `components.json`, factory commands; `--boot` adds boot artifacts | ✅ / 📐 `--boot` |
| `ringctl init / join --token / leave / status / doctor` | Membership lifecycle | 📐 |
| `ringctl put / get / scan / watch` | Config/KV operations | 📐 |
| `ringctl vault put / read --offset --length / rm` | Object storage, random access | 📐 |
| `ringctl db ls / put / get` | Typed databases | 📐 |
| `ringctl sync --source --targets` | Container interleave sync | 📐 |
| `ringctl recalibrate / elevate / attest / drivers` | Fleet operations | 📐 |
| `ringctl audit prove --record N` | Merkle inclusion proof | 📐 (kernel ✅) |

Exit codes: `0` ok · `1` validation · `2` usage · `3` dependency · `4` factory · `5` ring
operation refused (quorum/attestation/subscription).

---

## 14. Repository layout

```
gen-srsp-binder-protocol/
├── src/                      # SRSP kernel ✅ (vendored genetic_cipher.hpp ⚠️ to be removed)
├── docs/                     # 01-concepts … 04-recipes ✅
├── secure-ring-state-protocol.md   # full protocol specification
├── prototype1_gen_srsp_server.md   # prototype record: factory, loader, adapter, planner
├── factory/cipher.yaml       # gcgen v4 factory (target) 📐→✅ emit-verified
├── genring/                  # loader.py, planner (target home in this repo)
├── service/                  # ringd, ringctl, profiles (target) 📐
├── adapters/                 # cipher_component.*, ring-mapdb contract (target)
├── tests/  benchmarks/       # ⚠️ missing — restore before trusting `make test`
├── Makefile
└── LICENSE                   # ⚠️ dropped in rename — restore (MIT)
```

---

## 15. Glossary

Every term used above, defined once.

| Term | Definition |
| --- | --- |
| **AAD** | Associated authenticated data: bytes covered by the tag but not encrypted (session ids, nonces). |
| **AEAD** | Authenticated encryption with associated data; confidentiality + integrity in one primitive (here: ChaCha20-Poly1305). |
| **Anchor** | A ring member with a public endpoint; entry point for remote clients and attestation verdicts. |
| **Attestation** | Proving device authenticity: a signed quote (identity + measured boot + epoch + upkeep) verified by ring quorum. |
| **Audit log** | Append-only hash chain of every ring event; tamper breaks the chain at the edited record. |
| **Binder** | This project's service role: binding machines into a ring and binding databases to clients. |
| **Bit mode / width** | Container operating granularity in bits (byte = 8); arbitrary widths supported by the cipher core. |
| **Bulk lane** | Data-plane cipher path: the component's default pipeline with the ChaCha20-Poly1305 terminal. |
| **Chaff** | Decoy chunks indistinguishable from real ones; hides object counts and access patterns. |
| **Chunk** | Fixed-size (power-of-two) piece of an object; the unit of placement, replication and range reads. |
| **Cipher factory** | The gcgen YAML definition that generates the cipher component; sealed by gcpack. |
| **Component (gcgen)** | A generated shared library exposing the gc C ABI (version 2) plus a hash-pinning loader. |
| **Container object** | `gen_cipher`'s bit-level data container: fast, memory-hungry, with window locks for parallel access. |
| **Control lane** | Control-plane cipher path: pool 0, single member, 13-op genetic permutation; small frames only. |
| **Epoch** | A numbered key generation derived from the master; rotation limits any key's lifetime. |
| **Electronic password (EP)** | Runtime secret derived from the password plus the localized-spinlock vector; gates subscription data. |
| **Elevation** | Promoting a node's role (observer→member→voter→anchor) or the cipher suite, via consensus. |
| **Envelope (SRC2)** | The service's frame: magic, length, chunk, authenticated lane byte, ciphertext, HMAC tag. |
| **gcgen** | `gen_cipher`'s component generator (v4 YAML schema): emits sources, C header, loader, tests, CMake. |
| **gcpack** | `gen_cipher`'s definition packer (`gcdef_pack.py`): pack/unpack/run/info; `--encrypt` seals designs. |
| **gen_cipher** | The separate cipher repository (renamed from genetic_cipher); owns all cryptography code. |
| **gen_data_component** | Sibling factory for data components; hosts the ring-mapdb adaptor. |
| **gen_desktop** | Sibling desktop/app factory (cppux + CXScript); builds specific browsers over ring tables. |
| **gen_kernel** | Sibling OS image factory; consumes boot artifacts and driver packs in its image stage. |
| **gen_studio** | Sibling visual studio; draws rings and exports `ring.yaml`. |
| **GenContainer** | The unified database facade; presents ring tables (via mapdb) to all consumers. |
| **Gossip** | UDP heartbeat/discovery traffic; feeds the state machine's peer/quorum guards. |
| **Hash chain** | Each audit record hashes its predecessor; editing any record invalidates all successors. |
| **Hash pin** | A build-time digest of the component embedded in the loader; mismatch refuses to load. |
| **Heartbeat** | Periodic liveness/attestation message; expiry degrades state or trust. |
| **HRW (rendezvous) hashing** | Placement by `HMAC(placement_key, node‖chunk)` scores; top-replica nodes win. |
| **Inclusion proof** | Merkle path proving a record belongs to the audit log without shipping the log. |
| **Interleave** | PRNG-scheduled splitting of container bit-runs across selected nodes, mixed with chaff. |
| **Invite token** | Short-lived, quorum-scoped credential allowing a new node to join. |
| **Keyed names** | On-disk chunk names are keyed hashes; directory listings reveal nothing. |
| **Lane** | One cipher path inside the component (control or bulk); authenticated in SRC2. |
| **Lease** | A lock with an expiry; crashed holders cannot wedge resources forever. |
| **Localized spinlock** | A lease lock scoped to a local file; its version/expiry feeds EP derivation. |
| **Manifest** | The encrypted, consensus-committed map of an object: chunks, hashes, owners, epoch, version. |
| **mapdb** | The key-value table engine in gen_data_component; the adaptor's table dialect. |
| **mapdb adaptor** | `ring-mapdb`: exposes ring databases as mapdb tables over the control socket. |
| **Membership** | The roster of nodes, stored as consensus-backed KV keys; changes force epoch advance. |
| **Merkle root** | Single hash summarizing the audit log; enables compact inclusion proofs. |
| **Node** | One machine running a ring profile; identified by a kebab-case id and address. |
| **Observer / member / voter** | Roles: read-only attested / participates in data / counts toward quorum. |
| **Password** | Subscription principal secret, provider-controlled, rotated on the epoch schedule. |
| **Placement** | The function deciding which nodes hold a chunk; keyed so outsiders cannot compute it. |
| **Placement key** | Epoch-derived HMAC key (`derive_labeled("placement", epoch)`) driving HRW scores. |
| **Privatized database** | A node-owned namespace (e.g., a phone's) that syncs selectively, never fully replicated. |
| **Profile** | A feature-gated build of the service: ringd, ring-router, ring-mobile, ring-boot, ring-mapdb. |
| **Protected store** | Local encrypted region holding keys, lock state and upkeep; measured at boot; never synced. |
| **PRNG** | Pseudorandom generator; here `CryptographicPRNG`, owned by the generated component, epoch-seeded. |
| **Proposal** | A transaction offered to the ring; commits at quorum, rejects early when quorum is impossible. |
| **Quorum** | The majority (or configured count) of voters required to commit or sign verdicts. |
| **Random access** | Reading/writing arbitrary byte ranges by touching only the covering chunks. |
| **Range read** | `read(id, offset, length)` → fetch chunks `offset/size … (offset+len-1)/size` only. |
| **Recalibration** | Regenerating/resealing the cipher component and re-wrapping data under a new epoch. |
| **Relay (ring-router)** | Embedded store-and-forward profile; moves sealed containers, holds no plaintext. |
| **Replication (full/partial)** | Full: every voter holds it (config). Partial: only HRW-selected replica owners hold chunks. |
| **Repurpose** | Post-wipe re-adoption: fresh identity, blank observer node, admin-approved rejoin. |
| **Ring** | The set of bound machines sharing keys, consensus, placement and audit. |
| **ringctl** | The management CLI (init/join/leave/status/doctor/recalibrate/elevate/attest/drivers…). |
| **ringd** | The service daemon on each machine; runs all planes. |
| **Roster** | The node list; its canonical JSON hash pins the ring's identity in the lock file. |
| **Seal / open** | Envelope encrypt+tag / verify+decrypt operations. |
| **Session** | A handshake-established, transcript-bound key context between two peers. |
| **Sliding window** | Epoch policy accepting a few past epochs so peers can rotate out of lockstep. |
| **Spinlock (distributed)** | The kernel's lease-based mutual exclusion with versions and auto-reclaim. |
| **SRC2** | Current envelope version; adds the authenticated lane byte (SRC1 lacked it). |
| **Subscription** | Provider-controlled access entitlement enforced cryptographically via password+EP. |
| **Sync-then-wipe** | On quorum-signed reject: upload unsynced data within budget, then cryptographic erase. |
| **Tier (1/2/3)** | Configuration levels: Core (required) / Operations (defaults) / Expert (opt-in, gated). |
| **Transcript hash** | Hash of the whole handshake; both sides derive the session key from it. |
| **Trust upkeep** | Pairwise, TTL-bound signed status records between two data points; expiry degrades trust. |
| **Vault** | The concealed file/blob database; source of interleaved sync. |
| **Version** | Monotonic counter on keys, locks and manifests; detects stale holders and conflicts. |
| **WAL** | Write-ahead log; here the audit chain doubles as the store's durability journal. |
| **Watcher** | A callback registered on a key; fires on committed change. |
| **Window (container)** | A lockable region of a container enabling bounded, parallel bit operations. |
| **Wipe (cryptographic erase)** | Revoking epochs and destroying the protected-store master so data is unreadable. |

---

## 16. Roadmap

- **P0 — close the loop:** restore `tests/` + `benchmarks/` and `LICENSE`; real component
  build on a C++20 host; re-run the adapter suite against it; delete the vendored header;
  per-peer session table; TCP/UDP transport shim; audit-WAL persistence; consensus in front
  of `store::batch`.
- **P1 — the service:** `ringd` + `ringctl`, invite-join membership, gossip-driven guards,
  typed databases, range I/O, keyed HRW placement + chaff.
- **P2 — the fleet:** boot attestation agent + gen_kernel hook, sync-then-wipe + repurpose
  (with the two-signature/grace safeguards), elevation, driver packs, subscription EP +
  protected store + trust upkeep.
- **P3 — the conglomerate:** `ring_socket` gcgen extension, container interleave sync,
  ring-mapdb adaptor + specific browsers, gen_studio export/import, router/mobile profiles,
  PQC suite elevation, package signing via gen_cipher (ML-DSA/SHA-384).

## 17. License

MIT — (c) Anthony Matarazzo 2026. ⚠️ Restore the `LICENSE` file dropped during the repo
rename. The cipher factory lives in [`gen_cipher`](https://github.com/amatarazzoconsulting/gen_cipher)
under its own license; this repository never vendors its headers in the target layout.
