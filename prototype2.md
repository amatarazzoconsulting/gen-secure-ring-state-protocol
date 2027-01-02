# `gen-srsp-binder-protocol` — `genring`

**A system of multiple computers used to bind machines into one concealed, encrypted ring.**

[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](#17-license)
[![C++20](https://img.shields.io/badge/C%2B%2B-20-blue)](#12-building-and-testing)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](#12-building-and-testing)
[![Schema: genring/v1](https://img.shields.io/badge/schema-genring%2Fv1-informational)](#5-the-three-tier-configuration-model)
[![gc ABI: 2](https://img.shields.io/badge/gc%20ABI-2-informational)](#10-gcgen-integration-matrix)
[![srsp ABI: 3](https://img.shields.io/badge/srsp%20ABI-3-informational)](#10-gcgen-integration-matrix)
[![Platforms](https://img.shields.io/badge/platforms-linux%20%7C%20windows%20%7C%20macos-lightgrey)](#2-prototype-implications)
[![Status: design](https://img.shields.io/badge/status-design-orange)](#2-prototype-implications)

---

## Table of contents

1. [What this is](#1-what-this-is)
2. [Prototype implications](#2-prototype-implications)
3. [Ecosystem and separation of concerns](#3-ecosystem-and-separation-of-concerns)
4. [Architecture](#4-architecture)
5. [The three-tier configuration model](#5-the-three-tier-configuration-model)
6. [Databases, cloud availability, and the mapdb adaptor](#6-databases-cloud-availability-and-the-mapdb-adaptor)
7. [Security model](#7-security-model)
8. [Device lifecycle: attestation, wipe, repurpose, elevation, drivers](#8-device-lifecycle-attestation-wipe-repurpose-elevation-drivers)
9. [Container objects, PRNG, interleaving, sockets](#9-container-objects-prng-interleaving-sockets)
10. [gcgen integration matrix](#10-gcgen-integration-matrix)
11. [`gen_srsp.py` — the generator and runtime engine](#11-gen_srsppy--the-generator-and-runtime-engine)
12. [Building and testing](#12-building-and-testing)
13. [Five examples, simple to complex](#13-five-examples-simple-to-complex)
14. [Command reference](#14-command-reference)
15. [Repository layout](#15-repository-layout)
16. [Glossary — every term defined](#16-glossary--every-term-defined)
17. [License](#17-license)

---

## 1. What this is

`genring` is the **binder**: a service component you run on each machine that binds a set of computers into a *secure ring* — a group that shares encrypted databases, configuration and files without any member (or eavesdropper) knowing where all the data lives.

You describe the ring once, in a YAML file (`ring.yaml`, schema `genring/v1`). `gen_srsp.py` validates it, drives **gcgen** (from the separate [`gen_cipher`](https://github.com/amatarazzoconsulting/gen_cipher) repository) to generate the cipher component, seals the design with **gcpack**, and emits a deterministic build plan plus a component manifest. The `ringd` daemon on each machine then keeps the ring alive: membership, consensus, epoch rotation, placement, sync, attestation.

### Capability matrix

| Capability | Description |
| --- | --- |
| SRSP protocol kernel | 9-state lifecycle, 3-step handshake, epoch key rotation, quorum consensus, lease locks, versioned KV store, hash-chained audit log. |
| YAML ring definition | `genring/v1`, three-tier options, typed errors, deterministic `ring.lock.json` plan. |
| gcgen cipher factory | One generated component, two deterministic lanes: bulk = ChaCha20-Poly1305 terminal, control = 13-op genetic pool. |
| SRC2 envelope | Authenticated framing: length + chunk + authenticated lane byte + HMAC-SHA256 tag (43 bytes overhead). |
| Concealed placement | Keyed rendezvous hashing, keyed chunk names, chaff decoys, hidden manifests. |
| Typed databases | `config`, `documents`, `timeseries`, `vault`, `cache` over KV + chunked objects. |
| Cloud availability | Every client reaches every database through anchors; no client stores everything; local cache absorbs latency. |
| mapdb adaptor | Ring databases exposed as `gen_data_component` mapdb tables → GenContainer → specific-browser apps. |
| Boot attestation | Cloud authenticates device authenticity every boot and in real time; reject → sync-then-wipe → repurpose. |
| Ring elevation | Role ladder (observer → member → voter → anchor); cipher-suite elevation via recalibration. |
| Driver packs | Signed driver bundles fetched from the vault, hash-pinned, consumed by gen_kernel or hotplug. |
| Subscription trust | System-controlled passwords + electronic passwords, localized file spinlocks, protected local store, pairwise trust upkeep. |
| Container-object sync | Bit-packed containers with window locks, PRNG-randomized interleaving across selected machines, gcgen socket transport. |
| Fast recalibration | Engine interprets sealed `.gcdef.enc` packs at runtime; cipher changeover without recompilation. |
| ABI linkage lock | Link-time, load-time and data-time contract enforcement between tiers, service and engine. |
| Multi-OS/device profiles | Full service, embedded router relay, mobile privatized node, boot agent, adaptor — one factory, many targets. |

**What it is not:** not a reviewed cryptosystem, not a general-purpose cloud, not a replacement for a compositor or an OS. It is the storage/trust binder inside the `gen_*` operating-system pipeline.

---

## 2. Prototype implications

Status legend used everywhere in this document:

| Tag | Meaning |
| --- | --- |
| ✅ | Implemented and verified by execution. |
| 🧪 | Verified against a mock stand-in; real integration still pending. |
| 📐 | Design in this document; code does not exist yet. |
| ⚠️ | Known gap or hazard in the current tree. |

### Verified

- SRSP kernel modules compile and demo (`make -s all`, `./bin/demo`, `./bin/teaching`). ✅
- `gcgen --input factory/cipher.yaml --emit-only` succeeds: component sources, C header, hash-pinning loader (dual pins, memfd on Linux, Windows path, ABI-2 negotiation), tests, CMake. ✅
- `genring lint --strict --check-files` and `genring plan` pass on the sample ring; 12/12 loader unit tests; plan output is deterministic. ✅
- SRC2 adapter: 15/15 checks (round-trip, tamper, wrong key, wrong AAD, cross-lane rejection, empty input, missing library, pin mismatch) — against a mock gc-ABI component. 🧪

### Honest boundaries

- The genetic lane is a permutation pipeline + HMAC, not a reviewed AEAD. Bulk data therefore rides the ChaCha20-Poly1305 terminal; the genetic lane carries small control frames only.
- Wipe is irreversible. The attestation/wipe design is fail-*locked* by default; fail-*wiped* requires explicit Tier-3 opt-in, quorum+provider dual signatures and a grace window.
- The engine is designed to interpret sealed packs at runtime without recompilation, but the interpreter is source-complete only after the P0 milestone.
- Windows/macOS component builds are source-complete but unvalidated; only Linux x86_64 has execution evidence.

---

## 3. Ecosystem and separation of concerns

`gen_cipher` stays **separate on purpose**: the cipher factory is already complex, and the binder will be complex too. The binder never links `genetic_cipher.hpp` directly — it links only the **generated component's C ABI** through the emitted, hash-pinned loader.

| Repository | Role |
| --- | --- |
| [`gen_cipher`](https://github.com/amatarazzoconsulting/gen_cipher) | Cipher factory: `genetic_cipher.hpp`, `genetic_prng.hpp`, `gcgen.py`, `gcdef_pack.py` (`gcpack`). Owns all cryptography code. |
| [`gen-srsp-binder-protocol`](https://github.com/amatarazzoconsulting/gen-srsp-binder-protocol) | This repo: SRSP kernel, `gen_srsp.py`, `ringd`/`ringctl`, adaptors, lifecycle policy. Owns distribution, storage, trust. |
| [`gen_studio`](https://github.com/amatarazzoconsulting/gen_studio) | Visual design studio: draws the ring, exports `ring.yaml`, imports `ring.lock.json`. |
| [`gen_kernel`](https://github.com/amatarazzoconsulting/gen_kernel) | OS image factory: consumes boot artifacts in its image stage. |
| [`gen_desktop`](https://github.com/amatarazzoconsulting/gen_desktop) | Desktop/app factory (cppux + CXScript): specific-browser applications over ring tables. |
| [`gen_data_component`](https://github.com/amatarazzoconsulting/gen_data_component) | Data-component factory: hosts the `ring-mapdb` adaptor. |

```
gen_studio ──exports──▶ ring.yaml ──gen_srsp.py plan──▶ ring.lock.json + abi.contract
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
├────────────────────────── CONTROL PLANE ─────────────────────────────┤
│ SRSP kernel: state machine · handshake · epochs · consensus · leases  │
│ membership KV · audit log (WAL) · trust upkeep · subscription gate    │
├────────────────────────── DATA PLANE ────────────────────────────────┤
│ object layer: manifests · chunks · range I/O · chaff · keyed names    │
│ container objects: bit packing · window locks · PRNG interleave       │
│ frames: SRC2 / bulk lane (ChaCha20-Poly1305) · gcgen socket transport │
├────────────────────────── FACTORY (build time) ──────────────────────┤
│ gen_srsp.py: generator, contract, emit, engine verify                 │
│ gcgen: component + loader + PRNG + socket ext · gcpack: sealed design │
└──────────────────────────────────────────────────────────────────────┘
```

### 4.2 Component taxonomy

`gen_srsp.py plan` writes `components.json` identifying every integrable component, its profile, and its OS/arch matrix:

| Component | Kind | Purpose | Targets |
| --- | --- | --- | --- |
| `ring-cipher` | gcgen shared lib | Both lanes, PRNG, socket ext; hash-pinned loader | linux/win/mac × x86_64/arm64 |
| `ringd` | service | Full node: all planes, local storage | linux (win/mac source) |
| `ringctl` | CLI | Management verbs over the control socket | same as ringd |
| `libringsdk` | client lib | Embed in apps: open databases, range reads, watches | all desktop OSes |
| `ring-router` | relay service | Store-and-forward only, no plaintext, no keys beyond transport | embedded linux |
| `ring-mobile` | privatized node | Phone profile: private namespace, selective sync | android/ios (planned) |
| `ring-boot` | initramfs agent | Boot attestation, sync-then-wipe, repurpose offer | linux (gen_kernel hook) |
| `ring-mapdb` | adaptor | Ring databases as mapdb tables | all desktop OSes |
| `ring-drivers` | signed packs | Driver bundles in the vault, hash-pinned | per gen_kernel arch |

### 4.3 Expansion seams

Database types, placement strategies, cipher lanes, transport adapters, component profiles, attestation verifiers and adaptor dialects are all additive — new ones drop in without touching the kernel.

---

## 5. The three-tier configuration model

All `ring.yaml` options live in **exactly three tiers**. A Tier-1-only file is a complete, lintable ring; defaults fill the rest. Higher tiers add control, never requirements.

| Tier | Name | Rule |
| --- | --- | --- |
| **1** | **Core** | Required identity: who the ring is, which machines, which cipher factory. |
| **2** | **Operations** | Recommended policy: quorum, membership, transport, placement, objects, databases, service, cloud, recalibration. Every key has a safe default. |
| **3** | **Expert** | Opt-in power: concealment, interleaving, attestation/wipe/repurpose, drivers, elevation, subscription, protected store, engine, component matrix. Hazard keys need explicit confirmation values. |

`genring lint` reports which tiers a file uses; `--strict` promotes warnings to errors.

### Tier 1 — Core (required)

| Key | Meaning |
| --- | --- |
| `apiVersion` | Must be `genring/v1`. |
| `kind` | Must be `secure_ring`. |
| `metadata.name` | Ring name, lowercase kebab-case, 2–63 chars. |
| `cipher_factory.definition` | Path to the gcgen factory YAML. |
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
| `ring.transport.heartbeat_ms` | `2000` | Feeds the state machine's guards. |
| `placement.strategy` | `rendezvous` | Keyed HRW placement. |
| `placement.replicas` | `min(3, N)` | Copies per chunk. |
| `objects.chunk_size` | `1MiB` | Power of two, 4KiB–64MiB; random-access granularity. |
| `objects.bulk_lane` | `chacha_aead` | Data-plane cipher. |
| `objects.control_lane` | `genetic` | Control-plane cipher. |
| `databases[]` | one `config` DB | Typed databases (§6). |
| `cloud.anchors` | none | Nodes with public endpoints for remote clients. |
| `cloud.cache_mb` | `512` | Local read cache per client. |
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
| `placement.conceal.keyed_names` | On-disk names are keyed hashes. |
| `placement.conceal.chaff_ratio` | 0.0–0.9 decoy fraction; requires keyed names. |
| `placement.conceal.hide_manifest` | Manifests are themselves encrypted, placed objects. |
| `interleave.enabled` / `targets` / `window_mb` | Container-object interleaving across selected nodes. |
| `attestation.mode` | `every_boot` + `realtime_ms` heartbeat re-auth. |
| `attestation.on_reject` | `lock` (default), `sync_then_wipe`, `wipe`. Hazard values require `wipe.confirm: quorum_and_grace`. |
| `attestation.sync_budget_s` | Max seconds to upload unsynced data before wipe. |
| `attestation.repurpose` | `offer` — after wipe, present as a blank node for re-adoption. |
| `drivers.packs[]` | Signed driver bundles in the vault. |
| `elevation.ladder` | `observer → member → voter → anchor`. |
| `subscription.provider` / `upkeep_ttl_s` | Subscription control and pairwise trust TTL. |
| `protected.path` | Encrypted local store for keys, locks, upkeep. |
| `engine.enabled` / `ops` / `fast_recalibrate` / `kat_required` | Runtime cipher engine controls. |
| `components.profiles[]` | Which component profiles to emit. |

---

## 6. Databases, cloud availability, and the mapdb adaptor

### 6.1 Database types

| Type | Built for | Replication default |
| --- | --- | --- |
| `config` | Settings, flags, roster, membership | full (every voter) |
| `documents` | Structured records, project files | partial (replicas) |
| `timeseries` | Telemetry, metrics, logs | partial, segment-based |
| `vault` | Files/blobs from the filesystem | partial + conceal |
| `cache` | Derived/ephemeral data | none (local) |

All types share consensus, epochs, audit and watches.

### 6.2 Cloud availability without full storage

**Every client can reach every database; no client stores everything.** Anchors are ring members with public endpoints (`cloud.anchors`). A client connects to any anchor, resolves the encrypted manifest, and fetches only the chunks it needs from their HRW owners. Remote access is slower — mitigations: local `cache` database, `cloud.cache_mb` read cache, prefetch on watch events, hot chunks near anchors via labels. Correctness never depends on the cache: manifests are consensus-committed and versioned.

### 6.3 The mapdb adaptor and specific browsers

`ring-mapdb` (generated in `gen_data_component`) connects to `ringd`'s control socket and exposes ring databases as mapdb tables. GenContainer then presents those tables to any consumer — including cppux apps from `gen_desktop`. That is the path for **specific browsers**: purpose-built applications that browse one database with domain logic, rather than a generic file manager.

---

## 7. Security model

### 7.1 Two lanes, one component

All cryptography is generated by gcgen into **one sealed component**: the **bulk lane** (default pipeline, `chacha_aead` terminal — a real, self-contained AEAD) and the **control lane** (pool 0, single member, 13-op genetic permutation; deterministic because `run: [1,1]`).

### 7.2 SRC2 envelope

`"SRC2" | u32 plain length | u16 chunk | u8 lane | ciphertext | 32-byte HMAC-SHA256 tag`. The tag binds header + associated data + ciphertext; the lane byte is authenticated (SRC1 lacked it; the test suite caught cross-lane acceptance). Overhead: 43 bytes. Subkeys are domain-separated HMACs of the ring key (`genring/pw`, `genring/ep`, `genring/seed`, `genring/mac`); the raw key never enters the component.

### 7.3 Epochs and recalibration

Keys are derived per epoch from the master, never stored. A sliding window accepts peers slightly behind. Recalibration = consensus proposal → gcgen regeneration → gcpack reseal → pinned redistribution → lazy re-wrap → `revoke(old_epoch)` → the state machine's `sealed → probing (epoch_advanced)` edge.

### 7.4 Subscription: passwords and electronic passwords

The **system**, not the user, controls both secrets:

- The **password** identifies the subscription principal (device or account) and is rotated by the provider on the epoch schedule.
- The **electronic password (EP)** is derived at runtime from the password plus the **localized-spinlock vector** over the protected files: each file's lock resource id, lock version and lease expiry are mixed into the EP input. A device that has lost its leases derives a *different* EP and cannot open subscription-gated data.

### 7.5 Protected store and trust upkeep

Secrets, lock state and upkeep records live in the **protected store** (`protected.path`): a local encrypted filesystem region (vault lane), measured at boot, never synced. **Trust upkeep** is the pairwise status contract between two data points: A and B exchange signed, epoch-bound heartbeat attestations; each stores the other's record with a TTL (`subscription.upkeep_ttl_s`). Expiry degrades trust (node demoted toward observer, access re-auth required) — trust is maintained work, not a one-time grant.

---

## 8. Device lifecycle: attestation, wipe, repurpose, elevation, drivers

### 8.1 Boot attestation

`ring-boot` runs inside the gen_kernel initramfs:

1. Build a **quote**: device identity signature + measured-boot hash + current epoch + upkeep status.
2. Send to any anchor; the ring's verdict is **quorum-signed**.
3. `accept` → unseal the protected store; real-time re-attestation every `attestation.realtime_ms`.
4. `reject` → policy below. **Partition is not rejection**: unreachable anchors mean `lock` (degraded, local data sealed), never wipe.

### 8.2 Sync-then-wipe

On an explicit, quorum-signed reject with `on_reject: sync_then_wipe`:

1. **Sync first, best effort**: upload unsynced audit segments and vault chunks within `sync_budget_s`.
2. **Cryptographic erase**: revoke all epochs, destroy the protected-store master.
3. Wipe executes only on a **two-signature authorization** (ring quorum + provider key) after a grace window.

### 8.3 Repurpose

After wipe, with `attestation.repurpose: offer`, the device reboots into a blank-node mode: fresh identity key, no data, `observer` role. An administrator approves re-adoption, the node rejoins via the normal invite flow.

### 8.4 Ring elevation

Roles: **observer → member → voter → anchor**. `ringctl elevate --node X --to voter` is a consensus proposal gated by the subscription check. *Cipher-suite* elevation uses recalibration to a stronger factory.

### 8.5 Driver packs

Signed packs in the vault; verification reuses the gcgen loader's pin discipline.

---

## 9. Container objects, PRNG, interleaving, sockets

**Container objects** (from `gen_cipher`'s `genetic_cipher.hpp`) operate on data **in bits** at arbitrary widths — very fast, but memory-hungry — and expose a **window** mechanism that manages data locks for parallel operation.

1. Pack source data into width-N containers; bound memory with `interleave.window_mb` windows.
2. The **PRNG lives inside the generated C++ service component** (`prng: CryptographicPRNG` in the factory) — application code never instantiates a PRNG. The component is seeded per epoch through `gc_set_seed`.
3. The component computes a **keyed interleave schedule**: a PRNG permutation that splits bit-runs across the HRW-selected target set, interleaved with chaff runs.
4. Fragments are SRC2-sealed (bulk lane) and shipped over the **gcgen socket mechanism**: a `ring_socket` C++ extension adapter generated into the same component.

This is the client→cloud path for **all types of data from the filesystem vault**, in bit configurations, with randomized placement per epoch.

---

## 10. gcgen integration matrix

| Protocol aspect | Mechanism | Where generated |
| --- | --- | --- |
| Bulk confidentiality+integrity | `chacha_aead` terminal (default pipeline) | component core |
| Control confidentiality | 13-op genetic pool, single member, `run: [1,1]` | pool 0 |
| Frame integrity + lane binding | SRC2 HMAC envelope | service adapter |
| Key schedule | domain-separated HMAC subkeys → `gc_set_password/ep/seed` | adapter + ABI |
| PRNG | `CryptographicPRNG`, epoch-seeded, component-owned | factory `prng:` |
| Loader integrity | dual hash pins, memfd (Linux), ABI-2 negotiation | emitted `*_loader.hpp` |
| Design secrecy | `gcpack pack --encrypt` + bootstrap lib | gcpack |
| Sockets | `ring_socket` cpp-ext adapter | factory `extensions:` |
| Container interleave | window locks + keyed PRNG schedule | component + service |
| Recalibration | regen → reseal → repin → sliding re-wrap → revoke | orchestrator |
| Suite elevation (PQC) | add `pqc` terminal to bulk pipeline (never inside a pool) | factory edit + recalibrate |

---

## 11. `gen_srsp.py` — the generator and runtime engine

One Python generator owns every C++ artifact. Hand-written C++ exists only in the kernel; everything that crosses a tier boundary is **rendered from textual templates** (the same pattern gcgen uses), so the ABI is *exact by construction*.

### 11.1 Commands

| Command | Tier scope | What it does |
| --- | --- | --- |
| `lint ring.yaml [--strict]` | 1–3 | Validate; report which tiers the file uses; typed errors. |
| `plan ring.yaml` | 1–3 | `ring.lock.json` + `components.json` + `abi.contract` (hash + interface manifest). |
| `emit ring.yaml` | 1–3 | Render every template → `build/gen/*.hpp/.cpp`; patch loader pins. |
| `build ring.yaml` | 1–3 | Drive gcgen (`--build --run-tests`), then compile generated service TUs. |
| `pack ring.yaml --epoch N` | 3 | Produce an engine pack (`*.gcdef.enc`, GCE1) via gcpack + engine manifest + KAT vectors. |
| `engine verify pack.enc` | 3 | Offline: unseal, schema-check, run KAT against a host-built engine. |
| `verify-abi build/` | all | Recompute contract from artifacts; refuse mixed-generation objects. |
| `doctor` | all | Toolchain/deps check (gcgen, gcpack, C++20 compiler, PyYAML). |

### 11.2 The contract computation

```python
KERNEL_ABI = 3  # bumped by hand ONLY when a kernel interface changes

def tier_surface(doc): ...
def contract_hash(doc, templates_dir, registry_surface): ...
```

The hash covers **kernel revision + tier surface + registry surface + every template byte**. Change any of them → new contract → old objects cannot link or load against new ones.

### 11.3 ABI linkage lock

Three mechanisms, each covering a boundary:

| Mismatch | Caught by | When |
| --- | --- | --- |
| Kernel vs service from different plans | Inline-namespace mangling | **Link time** |
| Struct layout drift (compiler/packing) | `static_assert` / `offsetof` | **Compile time** |
| Wrong/tampered component `.so` | gcgen dual hash pins | **Load time** |
| Right bytes, wrong generation | `srsp_component_contract()` | **Load time** |
| Pack for a different engine build | Manifest `contract8` + MAC | **Swap time** |
| Frame for wrong lane/session | SRC2 lane byte + AAD tag | **Frame time** |

### 11.4 The runtime cipher engine

The component is built **once** by gcgen with the complete gen_cipher operation surface compiled in as a registry. A sealed pack then *selects, orders, and parameterizes* those ops at runtime:

```cpp
namespace srsp::engine {
class pipeline {
public:
    static pipeline from_pack(std::span<const std::byte> sealed, const creds& c);
    bytes seal(std::span<const std::byte> pt, uint64_t epoch) const;
    bytes open(std::span<const std::byte> ct, uint64_t epoch) const;
    uint64_t contract8() const;
};
class engine {
public:
    void swap(std::shared_ptr<const pipeline> next);  // atomic publish
};
}
```

**Load sequence (all gates before any plaintext touches the new pipeline):**

1. Verify quorum + provider signatures.
2. Verify sha256 against the consensus-committed proposal.
3. Unseal (bootstrap creds).
4. Schema + `contract8` + `required_ops` check.
5. Interpret ops into `bound_op` arrays.
6. **Run the shipped KAT vectors.** Any failure ⇒ refuse.
7. Publish.

### 11.5 Hot swap under the sliding window

```
ringctl recalibrate --fast
  → consensus proposal {epoch N+1, pack_sha256}
  → anchors distribute pack.enc to members
  → each node: gates 1–6 → engine.swap(pipeline_N+1)
  → seals use N+1 immediately; opens accept N … N−overlap
  → background re-wrap of chunks; revoke(N−overlap−1)
  → state machine: sealed → probing (epoch_advanced)
```

Changeover cost ≈ unseal + interpret + KAT = **milliseconds**, no compiler, no new binary, no new hash pin.

### 11.6 Two recalibration paths, one policy surface

| Path | Trigger | Cost |
| --- | --- | --- |
| **Fast (engine)** | New pack within the registry surface | ms, no toolchain |
| **Full (gcgen)** | Registry must grow, toolchain/arch change, component version bump, contract change | minutes, fleet build + repin |

---

## 12. Building and testing

```sh
# 1. Toolchain and deps
gen_srsp.py doctor

# 2. Validate and plan
gen_srsp.py lint ring.yaml --strict --check-files
gen_srsp.py plan ring.yaml

# 3. Emit and build
gen_srsp.py emit ring.yaml
gen_srsp.py build ring.yaml

# 4. Produce an engine pack and verify it
gen_srsp.py pack ring.yaml --epoch 47
gen_srsp.py engine verify build/pack-47.gcdef.enc

# 5. Post-build integrity
gen_srsp.py verify-abi build/
```

Requirements: g++/clang with C++20 (`<bit>`, `<span>`, coroutines), Python ≥ 3.11 + PyYAML for the planner, make. No third-party C++ libraries.

### Verification gates

1. *Link-lock test:* compile kernel from plan A, service from plan B → **must fail to link**.
2. *Layout test:* `static_assert` suite compiles on gcc/clang/msvc × arch matrix.
3. *Load-lock test:* tamper one byte of the `.so` → pin refusal; rebuild with bumped template → contract refusal.
4. *Engine KAT test:* pack produced on host reproduces vectors on device engine; corrupted pack refused at gate 3/6.
5. *Swap test:* concurrent seal/open across `engine.swap()` — no torn frames, window drains, old epoch revoked.
6. *Fast-vs-full equivalence:* a pack describing the compiled control lane produces byte-identical output to the compile-time lane.

---

## 13. Five examples, simple to complex

### Example 1 — Bench ring (Tier 1)

```yaml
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
gen_srsp.py lint ring.yaml --strict --check-files
gen_srsp.py plan ring.yaml --out build
gen_srsp.py emit ring.yaml
gen_srsp.py build ring.yaml
```

### Example 2 — Workshop ring (Tiers 1+2)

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
ringctl init -f ring.yaml
ringctl join --token <t> --address 10.0.0.12
ringctl vault put ./manual.pdf docs/manual.pdf
ringctl vault read docs/manual.pdf --offset 1048576 --length 4096
```

### Example 3 — Multi-database service (Tier 2)

```yaml
databases:
  - {name: fleet-config, type: config, replication: full}
  - {name: documents,   type: documents, replicas: 3}
  - {name: telemetry,   type: timeseries, retention: 30d}
  - {name: vault,       type: vault, conceal: true}
cloud: {anchors: [alpha], endpoint: ring.example.net:7443, cache_mb: 512}
```

```sh
ringctl db ls
ringctl db put telemetry cpu/load 0.42
# gen_data_component builds ring-mapdb; gen_desktop builds the projects browser
gen-desktop build --input projects-browser.yaml --out build
```

### Example 4 — Managed fleet (Tier 3)

```yaml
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
gen_srsp.py plan ring.yaml --boot --out build
ringctl attest status --node kiosk-7
ringctl elevate --node kiosk-7 --to voter
ringctl drivers fetch nic-intel-i226
```

### Example 5 — The conglomerate (Tier 3, heterogeneous)

```yaml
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
engine: {enabled: true, ops: full, fast_recalibrate: true, kat_required: true,
         suites: {vault: {window_mb: 256}}}
components: {profiles: [ringd, ring-router, ring-mobile, ring-boot, ring-mapdb, ring-drivers]}
```

```sh
gen_srsp.py plan ring.yaml --out build
ringctl sync vault --source mapdb:projects --targets atlas,desk-win,shed-mac
ringctl recalibrate
ringctl audit prove --record 4821
ringctl db ls --node phone-1
```

---

## 14. Command reference

| Command | Purpose | Status |
| --- | --- | --- |
| `genring lint ring.yaml [--strict] [--check-files]` | Validate; typed errors | ✅ |
| `genring plan ring.yaml [--out DIR] [--boot]` | Deterministic `ring.lock.json`, `components.json` | ✅ |
| `ringctl init / join --token / leave / status / doctor` | Membership lifecycle | 📐 |
| `ringctl put / get / scan / watch` | Config/KV operations | 📐 |
| `ringctl vault put / read --offset --length / rm` | Object storage, random access | 📐 |
| `ringctl db ls / put / get` | Typed databases | 📐 |
| `ringctl sync --source --targets` | Container interleave sync | 📐 |
| `ringctl recalibrate / elevate / attest / drivers` | Fleet operations | 📐 |
| `ringctl audit prove --record N` | Merkle inclusion proof | 📐 (kernel ✅) |

Exit codes: `0` ok · `1` validation · `2` usage · `3` dependency · `4` factory · `5` ring operation refused.

---

## 15. Repository layout

```
gen-srsp-binder-protocol/
├── gen_srsp.py                  # entry point: CLI, stage orchestration
├── gen_srsp/
│   ├── errors.py                # typed E-codes (E1xx … E5xx)
│   ├── loader.py                # genring/v1 load + 3-tier validate
│   ├── planner.py               # ring.lock.json, components.json
│   ├── contract.py              # ABI contract hash + interface registry
│   ├── render.py                # template engine ({{TOKEN}} substitution)
│   ├── registry.py              # op registry surface from gcdef_vocab + gcgen
│   └── factory.py               # gcgen/gcpack orchestration, pin patching
├── templates/
│   ├── srsp_abi.hpp.tmpl        # contract header + locked structs
│   ├── srsp_frame.hpp.tmpl      # SRC2 layout, lane enum
│   ├── srsp_registry.cpp.tmpl   # generated op table
│   ├── srsp_component.cpp.tmpl  # C ABI shim + dispatch table
│   ├── srsp_engine.hpp.tmpl     # engine public surface
│   ├── srsp_engine.cpp.tmpl     # registry dispatch, pack interpreter, KAT
│   ├── ringd_main.cpp.tmpl      # service skeleton
│   ├── ringctl_main.cpp.tmpl    # CLI skeleton
│   └── profile_*.cpp.tmpl       # router / mobile / boot variants
├── engine/
│   └── pack_format.md           # GCE1 handling + engine manifest spec
├── src/                         # hand-written SRSP kernel
├── factory/cipher.yaml          # gcgen v4 factory
├── tests/
├── Makefile
├── README.md
└── LICENSE                      # MIT
```

---

## 16. Glossary — every term defined

| Term | Definition |
| --- | --- |
| **AAD** | Associated authenticated data: bytes covered by the tag but not encrypted. |
| **AEAD** | Authenticated encryption with associated data; confidentiality + integrity in one primitive (ChaCha20-Poly1305). |
| **Anchor** | A ring member with a public endpoint; entry point for remote clients and attestation verdicts. |
| **Attestation** | Proving device authenticity: a signed quote verified by ring quorum. |
| **Audit log** | Append-only hash chain of every ring event; tamper breaks the chain. |
| **Binder** | This project's service role: binding machines into a ring and databases to clients. |
| **Bit mode / width** | Container operating granularity in bits (byte = 8). |
| **Bulk lane** | Data-plane cipher path: default pipeline with ChaCha20-Poly1305 terminal. |
| **Chaff** | Decoy chunks indistinguishable from real ones; hides access patterns. |
| **Chunk** | Fixed-size (power-of-two) piece of an object; unit of placement, replication, range reads. |
| **Cipher factory** | The gcgen YAML definition that generates the cipher component; sealed by gcpack. |
| **Component (gcgen)** | A generated shared library exposing the gc C ABI (version 2) plus a hash-pinning loader. |
| **Container object** | `gen_cipher`'s bit-level data container: fast, memory-hungry, with window locks. |
| **Control lane** | Control-plane cipher path: pool 0, single member, 13-op genetic permutation. |
| **Epoch** | A numbered key generation derived from the master; rotation limits any key's lifetime. |
| **Electronic password (EP)** | Runtime secret derived from the password plus the localized-spinlock vector. |
| **Elevation** | Promoting a node's role or the cipher suite, via consensus. |
| **Envelope (SRC2)** | Frame: magic, length, chunk, authenticated lane byte, ciphertext, HMAC tag. |
| **gcgen** | `gen_cipher`'s component generator (v4 YAML schema). |
| **gcpack** | `gen_cipher`'s definition packer (`gcdef_pack.py`): pack/unpack/run/info. |
| **gen_cipher** | The separate cipher repository (renamed from genetic_cipher). |
| **gen_data_component** | Sibling factory for data components; hosts the ring-mapdb adaptor. |
| **gen_desktop** | Sibling desktop/app factory (cppux + CXScript). |
| **gen_kernel** | Sibling OS image factory. |
| **gen_studio** | Sibling visual studio; draws rings and exports `ring.yaml`. |
| **GenContainer** | The unified database facade. |
| **Gossip** | UDP heartbeat/discovery traffic. |
| **Hash chain** | Each audit record hashes its predecessor. |
| **Hash pin** | A build-time digest of the component embedded in the loader. |
| **Heartbeat** | Periodic liveness/attestation message. |
| **HRW (rendezvous) hashing** | Placement by `HMAC(placement_key, node‖chunk)` scores. |
| **Inclusion proof** | Merkle path proving a record belongs to the audit log. |
| **Interleave** | PRNG-scheduled splitting of container bit-runs across selected nodes, mixed with chaff. |
| **Invite token** | Short-lived, quorum-scoped credential for a new node to join. |
| **Keyed names** | On-disk chunk names are keyed hashes. |
| **Lane** | One cipher path inside the component (control or bulk). |
| **Lease** | A lock with an expiry. |
| **Localized spinlock** | A lease lock scoped to a local file; its version/expiry feeds EP derivation. |
| **Manifest** | The encrypted, consensus-committed map of an object. |
| **mapdb** | The key-value table engine in gen_data_component. |
| **mapdb adaptor** | `ring-mapdb`: exposes ring databases as mapdb tables over the control socket. |
| **Membership** | The roster of nodes, stored as consensus-backed KV keys. |
| **Merkle root** | Single hash summarizing the audit log. |
| **Node** | One machine running a ring profile. |
| **Observer / member / voter** | Roles: read-only attested / participates in data / counts toward quorum. |
| **Password** | Subscription principal secret, provider-controlled. |
| **Placement** | The function deciding which nodes hold a chunk. |
| **Placement key** | Epoch-derived HMAC key driving HRW scores. |
| **Privatized database** | A node-owned namespace that syncs selectively. |
| **Profile** | A feature-gated build of the service: ringd, ring-router, ring-mobile, ring-boot, ring-mapdb. |
| **Protected store** | Local encrypted region holding keys, lock state and upkeep. |
| **PRNG** | Pseudorandom generator; here `CryptographicPRNG`, owned by the generated component. |
| **Proposal** | A transaction offered to the ring; commits at quorum. |
| **Quorum** | The majority (or configured count) of voters required to commit. |
| **Random access** | Reading/writing arbitrary byte ranges by touching only covering chunks. |
| **Range read** | `read(id, offset, length)` → fetch chunks `offset/size … (offset+len-1)/size` only. |
| **Recalibration** | Regenerating/resealing the cipher component and re-wrapping under a new epoch. |
| **Relay (ring-router)** | Embedded store-and-forward profile. |
| **Replication (full/partial)** | Full: every voter. Partial: only HRW-selected replica owners. |
| **Repurpose** | Post-wipe re-adoption as a blank observer node. |
| **Ring** | The set of bound machines sharing keys, consensus, placement and audit. |
| **ringctl** | The management CLI. |
| **ringd** | The service daemon on each machine. |
| **Roster** | The node list; its canonical JSON hash pins the ring's identity. |
| **Seal / open** | Envelope encrypt+tag / verify+decrypt operations. |
| **Session** | A handshake-established, transcript-bound key context between two peers. |
| **Sliding window** | Epoch policy accepting a few past epochs for skew. |
| **Spinlock (distributed)** | The kernel's lease-based mutual exclusion with versions and auto-reclaim. |
| **SRC2** | Current envelope version; adds the authenticated lane byte. |
| **Subscription** | Provider-controlled access enforced cryptographically via password+EP. |
| **Sync-then-wipe** | On quorum-signed reject: upload unsynced data within budget, then cryptographic erase. |
| **Tier (1/2/3)** | Configuration levels: Core / Operations / Expert. |
| **Transcript hash** | Hash of the whole handshake; both sides derive the session key from it. |
| **Trust upkeep** | Pairwise, TTL-bound signed status records between two data points. |
| **Vault** | The concealed file/blob database; source of interleaved sync. |
| **Version** | Monotonic counter on keys, locks and manifests. |
| **WAL** | Write-ahead log; the audit chain doubles as the store's durability journal. |
| **Watcher** | A callback registered on a key; fires on committed change. |
| **Window (container)** | A lockable region of a container enabling bounded, parallel bit operations. |
| **Wipe (cryptographic erase)** | Revoking epochs and destroying the protected-store master. |

---

## 17. License

MIT — (c) Anthony Matarazzo 2026. The cipher factory lives in [`gen_cipher`](https://github.com/amatarazzoconsulting/gen_cipher) under its own license; this repository never vendors its headers in the target layout.

---

---

## Production: file-by-file

I'll produce files in build-dependency order. After each file I'll pause and ask "continue?" before the next.

**Order:**

1. `gen_srsp/errors.py`
2. `gen_srsp/loader.py`
3. `gen_srsp/planner.py`
4. `gen_srsp/contract.py`
5. `gen_srsp/render.py`
6. `gen_srsp/registry.py`
7. `gen_srsp/factory.py`
8. `gen_srsp/__init__.py`
9. `gen_srsp.py`
10. `templates/srsp_abi.hpp.tmpl`
11. `templates/srsp_frame.hpp.tmpl`
12. `templates/srsp_registry.cpp.tmpl`
13. `templates/srsp_component.cpp.tmpl`
14. `templates/srsp_engine.hpp.tmpl`
15. `templates/srsp_engine.cpp.tmpl`
16. `templates/ringd_main.cpp.tmpl`
17. `templates/ringctl_main.cpp.tmpl`
18. `engine/pack_format.md`
19. `tests/test_loader.py`
20. `tests/test_contract.py`
21. `tests/test_render.py`
22. `tests/test_link_lock.py`

---

### File 1 of 22 — `gen_srsp/errors.py`

```python
# MIT License - (c) Anthony Matarazzo 2026
# gen_srsp/errors.py - typed error codes for the whole toolchain.
#
# Conventions (same as genkernel/v1, cppux/v1, gcgen):
#   E1xx  input / IO        E2xx definition (tier 1–3)
#   E3xx  planner / sizes   E4xx factory / template / contract
#   E5xx  runtime ring refused (quorum / attestation / subscription)
#   E6xx  engine / pack
#
# Every code is a stable, greppable string; never renumber. New codes append.
from __future__ import annotations

import sys
from typing import Optional

__all__ = ["Fail", "Code", "describe"]


class Code:
    # input / IO
    E100 = "E100"   # required runtime dependency missing (PyYAML)
    E101 = "E101"   # tabs not allowed in ring definitions
    E102 = "E102"   # definition must be a YAML mapping
    E103 = "E103"   # file not found (input path)
    E104 = "E104"   # read error / permission
    E105 = "E105"   # encoding error (utf-8 required)

    # definition — Tier 1 (core)
    E201 = "E201"   # apiVersion must be genring/v1
    E202 = "E202"   # kind must be secure_ring
    E210 = "E210"   # metadata.name invalid kebab-case
    E220 = "E220"   # nodes must be a non-empty list
    E221 = "E221"   # node id invalid
    E222 = "E222"   # duplicate node id
    E223 = "E223"   # node address required
    E224 = "E224"   # duplicate address
    E225 = "E225"   # node storage.path must be absolute
    E226 = "E226"   # node storage.capacity_gb must be positive
    E260 = "E260"   # cipher_factory.definition is required

    # definition — Tier 2 (operations)
    E230 = "E230"   # ring.quorum invalid
    E231 = "E231"   # ring.membership invalid
    E232 = "E232"   # transport ports must be distinct and in 1..65535
    E240 = "E240"   # placement.strategy unknown
    E241 = "E241"   # placement.replicas out of 1..N
    E242 = "E242"   # conceal.chaff_ratio out of 0.0..0.9
    E243 = "E243"   # chaff requires keyed_names
    E244 = "E244"   # hide_manifest requires keyed_names
    E250 = "E250"   # objects.chunk_size not a power of two in 4KiB..64MiB
    E251 = "E251"   # objects.bulk_lane unknown
    E252 = "E252"   # objects.control_lane unknown
    E262 = "E262"   # recalibrate.policy unknown
    E263 = "E263"   # sliding_window overlap_epochs out of 1..8
    E270 = "E270"   # service path must be absolute

    # definition — Tier 3 (expert)
    E280 = "E280"   # interleave targets must be node ids
    E281 = "E281"   # interleave.window_mb out of range
    E290 = "E290"   # attestation.on_reject unknown
    E291 = "E291"   # wipe.confirm missing or unknown
    E292 = "E292"   # attestation.sync_budget_s out of range
    E293 = "E293"   # elevation ladder invalid
    E294 = "E294"   # subscription.upkeep_ttl_s out of range
    E295 = "E295"   # components.profiles unknown

    # planner / sizes
    E300 = "E300"   # plan output directory not writable
    E310 = "E310"   # bad size literal (use bytes or KiB/MiB/GiB)
    E320 = "E320"   # deterministic plan violated (re-emit must equal)

    # factory / template / contract
    E400 = "E400"   # factory definition file missing on disk
    E410 = "E410"   # template has unbound tokens
    E411 = "E411"   # emit produced duplicate paths
    E420 = "E420"   # gcgen invocation failed
    E421 = "E421"   # gcpack invocation failed
    E430 = "E430"   # patching loader pins failed
    E440 = "E440"   # abi.contract hash mismatch between plan and emit
    E441 = "E441"   # mixed-generation artifacts in build/

    # runtime ring refused
    E500 = "E500"   # quorum lost / peers_seen false
    E510 = "E510"   # attestation reject
    E520 = "E520"   # subscription denied (password / EP / upkeep)
    E530 = "E530"   # wipe refused (quorum signature missing)
    E540 = "E540"   # elevation denied

    # engine / pack
    E600 = "E600"   # engine pack schema unknown
    E601 = "E601"   # engine pack contract8 mismatch
    E602 = "E602"   # engine pack missing required_ops
    E603 = "E603"   # engine pack unseal failed (MAC / bootstrap creds)
    E604 = "E604"   # engine pack KAT vector failed
    E605 = "E605"   # engine pack quorum/provider signature invalid
    E606 = "E606"   # engine pack epoch_binding not in sliding window


_DESCRIPTIONS = {
    Code.E100: "required runtime dependency missing",
    Code.E101: "tabs are not allowed in ring definitions",
    Code.E102: "definition must be a YAML mapping",
    Code.E103: "input file not found",
    Code.E201: "apiVersion must be genring/v1",
    Code.E202: "kind must be secure_ring",
    Code.E210: "metadata.name must be lowercase kebab-case (2..63 chars)",
    Code.E220: "nodes must be a non-empty list",
    Code.E221: "node id invalid",
    Code.E222: "duplicate node id",
    Code.E223: "node address required",
    Code.E224: "duplicate address",
    Code.E225: "node storage.path must be absolute",
    Code.E226: "node storage.capacity_gb must be positive",
    Code.E230: "ring.quorum must be 'majority' or 1..N",
    Code.E231: "ring.membership must be invite|quorum_vote|open",
    Code.E232: "transport ports must be distinct and in 1..65535",
    Code.E240: "placement.strategy must be rendezvous",
    Code.E241: "placement.replicas must be 1..N (node count)",
    Code.E242: "conceal.chaff_ratio must be 0.0..0.9",
    Code.E243: "chaff requires keyed_names",
    Code.E244: "hide_manifest requires keyed_names",
    Code.E250: "objects.chunk_size must be a power of two in 4KiB..64MiB",
    Code.E251: "objects.bulk_lane unknown",
    Code.E252: "objects.control_lane unknown",
    Code.E260: "cipher_factory.definition is required",
    Code.E262: "recalibrate.policy must be fixed_epoch|time_based|sliding_window",
    Code.E263: "sliding_window needs overlap_epochs in 1..8",
    Code.E270: "service path must be an absolute path",
    Code.E300: "plan output directory not writable",
    Code.E310: "bad size (use bytes or e.g. 1MiB)",
    Code.E400: "factory definition file missing on disk",
    Code.E410: "template has unbound tokens",
    Code.E440: "abi.contract hash mismatch between plan and emit",
    Code.E441: "mixed-generation artifacts in build/",
    Code.E500: "quorum lost",
    Code.E510: "attestation reject",
    Code.E520: "subscription denied",
    Code.E600: "engine pack schema unknown",
    Code.E601: "engine pack contract8 mismatch",
    Code.E602: "engine pack missing required_ops",
    Code.E603: "engine pack unseal failed",
    Code.E604: "engine pack KAT failed",
    Code.E605: "engine pack signature invalid",
    Code.E606: "engine pack epoch_binding not in sliding window",
}


class Fail(Exception):
    """Typed failure carrying a stable E-code. Exit codes are mapped in the CLI."""

    def __init__(self, code: str, message: str, *, hint: Optional[str] = None):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.hint = hint


def describe(code: str) -> str:
    """Human-readable short description for a code; falls back to the code itself."""
    return _DESCRIPTIONS.get(code, code)


def is_hazard(code: str) -> bool:
    """Hazard codes (Tier-3 wipe / elevation / subscription) require extra confirmation."""
    return code in {Code.E290, Code.E291, Code.E292, Code.E293,
                    Code.E530, Code.E540, Code.E601}


# Mapping from error code prefix -> CLI exit code.
EXIT_OK = 0
EXIT_VALIDATION = 1
EXIT_USAGE = 2
EXIT_DEPENDENCY = 3
EXIT_FACTORY = 4
EXIT_RING_REFUSED = 5
EXIT_ENGINE = 6


def exit_code_for(code: str) -> int:
    try:
        bucket = int(code[1:3]) // 100
    except (ValueError, IndexError):
        return EXIT_USAGE
    return {
        1: EXIT_VALIDATION,
        2: EXIT_VALIDATION,
        3: EXIT_USAGE,
        4: EXIT_FACTORY,
        5: EXIT_RING_REFUSED,
        6: EXIT_ENGINE,
    }.get(bucket, EXIT_USAGE)


def report(f: Fail, *, file=sys.stderr) -> int:
    """Print a Fail in the standard format and return the CLI exit code."""
    msg = f.code
    desc = describe(f.code)
    if desc != f.code:
        msg += f" ({desc})"
    msg += f": {f.message}"
    print(msg, file=file)
    if f.hint:
        print(f"hint: {f.hint}", file=file)
    return exit_code_for(f.code)
```

**What this gives you:** a single place every module in the toolchain imports for typed errors, with E-code buckets that map to CLI exit codes (1–6), short descriptions for lint output, and an `is_hazard()` gate the planner/engine use to refuse dangerous Tier-3 actions without explicit confirmation. All codes used by the files coming next are already declared here.

---

**Continue?** → next file is `gen_srsp/loader.py` (the `genring/v1` loader + three-tier validator).
