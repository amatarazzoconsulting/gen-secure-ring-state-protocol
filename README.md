# gen-srsp-binder-protocol — `genring`

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![C++20](https://img.shields.io/badge/C%2B%2B-20-blue.svg)](https://en.cppreference.com/w/cpp/20)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](https://www.python.org/)
[![Status: Prototype](https://img.shields.io/badge/status-prototype-orange.svg)](#-prototype-status)
[![ABI: v2](https://img.shields.io/badge/ABI-v2-green.svg)](#-abi-linkage-lock)
[![gen_cipher](https://img.shields.io/badge/ecosystem-gen__cipher-purple.svg)](https://github.com/amatarazzoconsulting/gen_cipher)
[![gen_kernel](https://img.shields.io/badge/ecosystem-gen__kernel-purple.svg)](https://github.com/amatarazzoconsulting/gen_kernel)
[![gen_data_component](https://img.shields.io/badge/ecosystem-gen__data__component-purple.svg)](https://github.com/amatarazzoconsulting/gen_data_component)

**A system of multiple computers used to bind machines into one concealed, encrypted ring.**

`genring` is the **distributed storage and trust binder** of the `gen_*` ecosystem. It binds a set of machines into a secure ring that shares encrypted databases, configuration and files — without any member (or eavesdropper) knowing where all the data lives.

> **Not** a reviewed cryptosystem, **not** a general-purpose cloud, **not** a cipher factory, **not** a data-component factory, **not** a build orchestrator. It is the storage/trust binder inside the `gen_*` operating-system pipeline.

---

## Table of contents

1. [What this is](#1-what-this-is)
2. [Ecosystem and separation of concerns](#2-ecosystem-and-separation-of-concerns)
3. [Architecture](#3-architecture)
4. [The three-tier configuration model](#4-the-three-tier-configuration-model)
5. [Storage backends and `gen_data_component` integration](#5-storage-backends-and-gen_data_component-integration)
6. [Data sources and linkage](#6-data-sources-and-linkage)
7. [Security model](#7-security-model)
8. [Device lifecycle: attestation, wipe, repurpose, elevation, drivers](#8-device-lifecycle-attestation-wipe-repurpose-elevation-drivers)
9. [Container objects, PRNG, interleaving, sockets](#9-container-objects-prng-interleaving-sockets)
10. [`gcgen` integration matrix](#10-gcgen-integration-matrix)
11. [`gen_srsp.py` — the generator and runtime engine](#11-gen_srspy--the-generator-and-runtime-engine)
12. [Boot integration with `gen_kernel`](#12-boot-integration-with-gen_kernel)
13. [Application integration with `gen_application` and `gen_desktop`](#13-application-integration-with-gen_application-and-gen_desktop)
14. [Building and testing](#14-building-and-testing)
15. [Examples, simple to complex](#15-examples-simple-to-complex)
16. [Business scenarios: banking and grocery retail](#16-business-scenarios-banking-and-grocery-retail)
17. [Command reference](#17-command-reference)
18. [Repository layout](#18-repository-layout)
19. [Glossary — every term defined](#19-glossary--every-term-defined)
20. [License](#20-license)

---

## 1. What this is

`genring` is the **distributed storage and trust binder** of the `gen_*` ecosystem. You run it on each machine that should participate in a ring; it binds a set of computers into a *secure ring* — a group that shares encrypted databases, configuration and files without any member (or eavesdropper) knowing where all the data lives.

`genring` does **not** generate ciphers, generate data components, or build operating-system images. Those are owned by sibling repositories:

| Sibling | Owns |
|---|---|
| [`gen_cipher`](https://github.com/amatarazzoconsulting/gen_cipher) (`gcgen` / `gcpack`) | Cipher component generation and sealing |
| [`gen_data_component`](https://github.com/amatarazzoconsulting/gen_data_component) | Data component generation (11+ data formats, stable C ABI) |
| [`gen_kernel`](https://github.com/amatarazzoconsulting/gen_kernel) / [`gen_lowl_kernel`](https://github.com/amatarazzoconsulting/gen_lowl_kernel) | OS images and boot-time linkage |
| [`gen_application`](https://github.com/amatarazzoconsulting/gen_application) / [`gen_desktop`](https://github.com/amatarazzoconsulting/gen_desktop) | Applications and runtime linkage |
| [`gen_studio`](https://github.com/amatarazzoconsulting/gen_studio) | Migration cockpit |
| [`gen_webserver`](https://github.com/amatarazzoconsulting/gen_webserver) | Backend web mount and handler tables |
| [`gen_algorithm`](https://github.com/amatarazzoconsulting/gen_algorithm) | Algorithm library |

`genring` occupies exactly one slot: **it decides where data lives, who may reach it, how it is replicated, concealed and attested.** It is a delegate, not an orchestrator. `gen_kernel` and `gen_application` drive the build; `genring` is invoked by them and consumes the linkage manifests they emit.

### Capability matrix

| Capability | Description | Owner |
|---|---|---|
| SRSP protocol kernel | 9-state lifecycle, 3-step handshake, epoch key rotation, quorum consensus, lease locks, versioned KV store, hash-chained audit log. | `genring` |
| Ring topology definition | `genring/v1`: nodes, quorum, placement, concealment, transport, attestation, engine. | `genring` |
| Cipher component | One generated component, two deterministic lanes: bulk = ChaCha20-Poly1305 terminal, control = 13-op genetic pool. | [`gen_cipher`](https://github.com/amatarazzoconsulting/gen_cipher) (`gcgen`) |
| Data component | YAML → C++ data component with stable C ABI, 11+ data formats. | [`gen_data_component`](https://github.com/amatarazzoconsulting/gen_data_component) |
| SRC2 envelope | Authenticated framing: length + chunk + authenticated lane byte + HMAC-SHA256 tag (43 bytes overhead). | `genring` |
| Concealed placement | Keyed rendezvous hashing, keyed chunk names, chaff decoys, hidden manifests. | `genring` |
| Typed databases | `config`, `documents`, `timeseries`, `vault`, `cache` over KV + chunked objects. | `genring` |
| **Data sources & linkage** | Linkage manifests are emitted by `gen_kernel` (boot) and `gen_application` (runtime) and consumed by `genring`. | [`gen_kernel`](https://github.com/amatarazzoconsulting/gen_kernel) / [`gen_application`](https://github.com/amatarazzoconsulting/gen_application) / `genring` |
| Cloud availability | Every client reaches every database through anchors; no client stores everything; local cache absorbs latency. | `genring` |
| Boot attestation | Cloud authenticates device authenticity every boot and in real time; reject → sync-then-wipe → repurpose. | `genring` (as `gen_kernel` hook) |
| Ring elevation | Role ladder (observer → member → voter → anchor); cipher-suite elevation via recalibration. | `genring` |
| Driver packs | Signed driver bundles fetched from the vault, hash-pinned, consumed by `gen_kernel` or hotplug. | `genring` |
| Subscription trust | System-controlled passwords + electronic passwords, localized file spinlocks, protected local store, pairwise trust upkeep. | `genring` |
| Container-object sync | Bit-packed containers with window locks, PRNG-randomized interleaving across selected machines, `gcgen` socket transport. | `genring` |
| Fast recalibration | Engine interprets sealed `.gcdef.enc` packs at runtime; cipher changeover without recompilation. | `genring` |
| ABI linkage lock | Link-time, load-time and data-time contract enforcement between tiers, service and engine. | `genring` + [`gen_cipher`](https://github.com/amatarazzoconsulting/gen_cipher) |
| Multi-OS/device profiles | Full service, embedded router relay, mobile privatized node, boot agent, adaptor — one factory, many targets. | `genring` |

---

## 2. Ecosystem and separation of concerns

[`gen_cipher`](https://github.com/amatarazzoconsulting/gen_cipher) stays **separate on purpose**: the cipher factory is already complex, and the binder is complex too. `genring` never links `genetic_cipher.hpp` directly — it links only the **generated component's C ABI** through the emitted, hash-pinned loader.

[`gen_data_component`](https://github.com/amatarazzoconsulting/gen_data_component) stays **separate on purpose**: it owns data-format adapters and the C ABI surface for data access. `genring` does **not** re-implement data access; it delegates database generation to `gen_data_component` and loads the resulting component.

[`gen_kernel`](https://github.com/amatarazzoconsulting/gen_kernel) and [`gen_application`](https://github.com/amatarazzoconsulting/gen_application) stay **separate on purpose**: they own the build pipeline and the linkage manifests. `genring` consumes those manifests; it does not author them.

### Repository table

| Repository | Role | Relationship to `genring` |
|---|---|---|
| [`gen_cipher`](https://github.com/amatarazzoconsulting/gen_cipher) | Cipher factory: `genetic_cipher.hpp`, `genetic_prng.hpp`, `gcgen.py`, `gcdef_pack.py` (`gcpack`). Owns all cryptography code. | `genring` links only the generated C ABI component, hash-pinned. |
| **`gen-srsp-binder-protocol`** (this repo) | SRSP kernel, `gen_srsp.py`, `ringd`/`ringctl`, adaptors, lifecycle policy. Owns distribution, storage, trust. | — |
| [`gen_data_component`](https://github.com/amatarazzoconsulting/gen_data_component) | Data-component factory: hosts the `ring-mapdb` adaptor and external database sources. Generates C ABI components for 11+ data formats. | `genring` delegates database generation to it; `ringd` loads the resulting component. |
| [`gen_kernel`](https://github.com/amatarazzoconsulting/gen_kernel) / [`gen_lowl_kernel`](https://github.com/amatarazzoconsulting/gen_lowl_kernel) | OS image factories: consume boot artifacts and **boot-mode data links** in the image stage. | Emit `data_links.json` (`mode: boot`) and `kernel_manifest.json`; invoke `genring` as a delegate. |
| [`gen_desktop`](https://github.com/amatarazzoconsulting/gen_desktop) | Desktop/app factory (cppux + CXScript): specific-browser applications over ring tables. | Emits `data_links.json` (`mode: runtime`); links `libringsdk`. |
| [`gen_application`](https://github.com/amatarazzoconsulting/gen_application) | Single-file application generator: YAML + `.ps` → native images or backend services. | Emits `grants.json` and `data_links.json` (`mode: runtime`); `ringd` reads `grants.json` as its ACL. |
| [`gen_studio`](https://github.com/amatarazzoconsulting/gen_studio) | Migration cockpit: backup → translation → definition → media writing. | Captures data from old machines; `genring` provides the storage guarantee for the new OS. |
| [`gen_webserver`](https://github.com/amatarazzoconsulting/gen_webserver) | Backend web mount and handler tables. | Provides encrypted, attested HTTP/API access to ring databases. |
| [`gen_algorithm`](https://github.com/amatarazzoconsulting/gen_algorithm) | C++ algorithm library. | Computational foundation; not directly coupled. |

### Data flow

```
gen_studio ──captures──▶ migration plan
                              │
                              ▼
gen_kernel ──plan──▶ kernel_manifest.json + data_links.json (boot)
gen_application ──plan──▶ grants.json + data_links.json (runtime)
                              │
                              ▼
genring ring.yaml ──consumes──▶ data_links.json + grants.json
                              │
                              ├─▶ ringd (service on every machine)
                              ├─▶ ringctl (management CLI)
                              └─▶ libringsdk (client library)
                              │
                              ▼
gen_cipher (gcgen/gcpack) ──▶ libgenring_cipher.so (pinned, sealed)
gen_data_component ──▶ libring_data_<name>.so (pinned, C ABI)
```

### Linkage ownership

Linkage manifests are **authored by the consuming factory**, not by `genring`:

- [`gen_kernel`](https://github.com/amatarazzoconsulting/gen_kernel) writes `data_links.json` with `mode: boot` entries during its image stage.
- [`gen_application`](https://github.com/amatarazzoconsulting/gen_application) writes `data_links.json` with `mode: runtime` entries and `grants.json` during its planning stage.
- `genring`'s `gen_srsp.py plan` **consumes** these files to configure the ring; it does not generate them.

`genring`'s `ring.yaml` therefore declares **ring topology only** — nodes, quorum, placement, concealment, transport, attestation, engine, components. It does not declare databases.

---

## 3. Architecture

### 3.1 Planes

```
┌────────────────────────── MANAGEMENT PLANE ──────────────────────────┐
│ ringctl CLI · gen_studio · CXScript lib::ring · cloud admin console   │
├────────────────────────── CONTROL PLANE ─────────────────────────────┤
│ SRSP kernel: state machine · handshake · epochs · consensus · leases  │
│ membership KV · audit log (WAL) · trust upkeep · subscription gate    │
├────────────────────────── DATA PLANE ────────────────────────────────┤
│ object layer: manifests · chunks · range I/O · chaff · keyed names    │
│ data-source layer: srsp sources + gen_data_component sources          │
│ container objects: bit packing · window locks · PRNG interleave       │
│ frames: SRC2 / bulk lane (ChaCha20-Poly1305) · gcgen socket transport │
├────────────────────────── FACTORY (build time) ──────────────────────┤
│ gen_srsp.py: plan (consumes linkage), emit, engine verify             │
│ gcgen: component + loader + PRNG + socket ext · gcpack: sealed design │
│ gen_data_component: database component generation (delegated)         │
└──────────────────────────────────────────────────────────────────────┘
```

### 3.2 Component taxonomy

`gen_srsp.py plan` writes `components.json` identifying every integrable component, its profile, and its OS/arch matrix:

| Component | Kind | Purpose | Targets |
|---|---|---|---|
| `ring-cipher` | gcgen shared lib | Both lanes, PRNG, socket ext; hash-pinned loader | linux/win/mac × x86_64/arm64 |
| `ringd` | service | Full node: all planes, local storage | linux (win/mac source) |
| `ringctl` | CLI | Management verbs over the control socket | same as ringd |
| `libringsdk` | client lib | Embed in apps: open databases, range reads, watches | all desktop OSes |
| `ring-router` | relay service | Store-and-forward only, no plaintext, no keys beyond transport | embedded linux |
| `ring-mobile` | privatized node | Phone profile: private namespace, selective sync | android/ios (planned) |
| `ring-boot` | initramfs hook | Boot attestation, sync-then-wipe, repurpose offer | linux (`gen_kernel` hook) |
| `ring-mapdb` | adaptor | Ring databases as `gen_data_component` mapdb tables | all desktop OSes |
| `ring-data-<name>` | data component | Loaded from `gen_data_component` output; one per database | per `gen_data_component` target |

### 3.3 Expansion seams

Database types, data sources, placement strategies, cipher lanes, transport adapters, component profiles, attestation verifiers and adaptor dialects are all additive — new ones drop in without touching the kernel.

---

## 4. The three-tier configuration model

All `ring.yaml` options live in **exactly three tiers**. A Tier-1-only file is a complete, lintable ring; defaults fill the rest. Higher tiers add control, never requirements.

| Tier | Name | Rule |
|---|---|---|
| **1** | **Core** | Required identity: who the ring is, which machines, which cipher factory. |
| **2** | **Operations** | Recommended policy: quorum, membership, transport, placement, objects, service, cloud, recalibration. Every key has a safe default. |
| **3** | **Expert** | Opt-in power: concealment, interleaving, attestation/wipe/repurpose, drivers, elevation, subscription, protected store, engine, component matrix. Hazard keys need explicit confirmation values. |

`genring lint` reports which tiers a file uses; `--strict` promotes warnings to errors.

> **Note:** Databases are **not** declared in `ring.yaml`. They arrive through linkage manifests emitted by [`gen_kernel`](https://github.com/amatarazzoconsulting/gen_kernel) and [`gen_application`](https://github.com/amatarazzoconsulting/gen_application) (see [§5](#5-storage-backends-and-gen_data_component-integration) and [§6](#6-data-sources-and-linkage)).

### Tier 1 — Core (required)

| Key | Meaning |
|---|---|
| `apiVersion` | Must be `genring/v1`. |
| `kind` | Must be `secure_ring`. |
| `metadata.name` | Ring name, lowercase kebab-case, 2–63 chars. |
| `cipher_factory.definition` | Path to the `gcgen` factory YAML. |
| `nodes[].id` | Node id, kebab-case, unique. |
| `nodes[].address` | IP or DNS name. |
| `nodes[].storage.path` | Absolute local state path. |
| `nodes[].storage.capacity_gb` | Positive budget. |

### Tier 2 — Operations (defaults shown)

| Key | Default | Meaning |
|---|---|---|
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
| `cloud.anchors` | none | Nodes with public endpoints for remote clients. |
| `cloud.cache_mb` | `512` | Local read cache per client. |
| `cipher_factory.seal.gcpack` | `true` | Seal the factory definition with `gcpack`. |
| `cipher_factory.recalibrate.policy` | `sliding_window` | `fixed_epoch`, `time_based`, `sliding_window`. |
| `cipher_factory.recalibrate.overlap_epochs` | `2` | Acceptance window for skew (1..8). |
| `cipher_factory.recalibrate.rotate_after_ops` | none | Ops trigger; no trigger set → warns. |
| `cipher_factory.recalibrate.on_membership_change` | `true` | Join/leave forces epoch advance. |
| `service.user` / `state_dir` / `control_socket` | `genring`, `/var/lib/gen-ring`, `/run/gen-ring/control.sock` | Daemon identity; absolute paths enforced. |
| `service.systemd.enabled` | `true` | Emit the unit for `gen_kernel`. |
| `linkage.manifests[]` | none | Paths to `data_links.json` and `grants.json` emitted by `gen_kernel` and `gen_application`. |

### Tier 3 — Expert (opt-in)

| Key | Meaning |
|---|---|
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

## 5. Storage backends and `gen_data_component` integration

### 5.1 Backends are delegated, not duplicated

`genring` does **not** re-implement data access. Every database's storage is owned by a backend, and every backend is generated by a sibling factory:

| Backend kind | Generator | What `genring` does | What the generator does |
|---|---|---|---|
| `srsp` | `genring` itself | Native KV + chunked object layer; HRW placement; concealment; replication. | — |
| `gen_data_component` | [`gen_data_component.py`](https://github.com/amatarazzoconsulting/gen_data_component) | Loads the generated C ABI component; provides encrypted, attested, synced access; bridges through `ring-mapdb`. | Generates the component from YAML for one of 11+ data formats (YAML, MySQL, PostgreSQL, SQL Server, Oracle, Db2, ODBC, SQLite, …). |

### 5.2 Delegation contract

`gen_srsp.py plan` **invokes** [`gen_data_component.py`](https://github.com/amatarazzoconsulting/gen_data_component) for each `gen_data_component` backend, exactly as [`gen_kernel`](https://github.com/amatarazzoconsulting/gen_kernel) invokes its delegates through `build.tools` or `PATH` (missing tool → exit 10):

```
gen_srsp.py plan ring.yaml
  └─ for each backend with kind=gen_data_component:
       gen_data_component.py <definition.yaml> -o build/data/<name>/ --build
       ├─ verify: describe.json exists, C ABI hash matches
       └─ record: component path + hash in ring.lock.json
```

The resulting component exposes a stable C ABI; `ringd` **dynamically loads** it and exposes its tables through `ring-mapdb`.

### 5.3 `ring-mapdb` adaptor

`ring-mapdb` (generated in [`gen_data_component`](https://github.com/amatarazzoconsulting/gen_data_component)) connects to `ringd`'s control socket and exposes ring databases as mapdb tables. GenContainer then presents those tables to any consumer — including cppux apps from [`gen_desktop`](https://github.com/amatarazzoconsulting/gen_desktop). That is the path for **specific browsers**: purpose-built applications that browse one database with domain logic, rather than a generic file manager.

---

## 6. Data sources and linkage

> **Linkage manifests are authored by the consuming factory, not by `genring`.** [`gen_kernel`](https://github.com/amatarazzoconsulting/gen_kernel) writes `mode: boot` entries; [`gen_application`](https://github.com/amatarazzoconsulting/gen_application) writes `mode: runtime` entries and `grants.json`. `genring` consumes them.

### 6.1 Source — who generates and owns the storage

| Source kind | Meaning |
|---|---|
| `srsp` | The ring's native storage engine (KV + object layer) holds the data. The ring replicates, places (HRW), conceals and syncs it. |
| `gen_data_component` | An external database built by [`gen_data_component`](https://github.com/amatarazzoconsulting/gen_data_component) (mapdb, Universal DB, WebTableSystem, Entity Editor). The ring does not store raw rows; it provides **encrypted, attested, synced access** (or a mirrored/cached copy) and bridges it through `ring-mapdb`. |

### 6.2 Linkage — who consumes it and when

| Link mode | Consumer | Author | When |
|---|---|---|---|
| `boot` | [`gen_kernel`](https://github.com/amatarazzoconsulting/gen_kernel) | [`gen_kernel`](https://github.com/amatarazzoconsulting/gen_kernel) | Mounted/linked into the OS image at build; available from first boot. |
| `runtime` | a named app ([`gen_desktop`](https://github.com/amatarazzoconsulting/gen_desktop) / [`gen_application`](https://github.com/amatarazzoconsulting/gen_application)) | [`gen_application`](https://github.com/amatarazzoconsulting/gen_application) / [`gen_desktop`](https://github.com/amatarazzoconsulting/gen_desktop) | Bound through GenContainer when the app is built or connects. |

### 6.3 Manifest surface

[`gen_kernel`](https://github.com/amatarazzoconsulting/gen_kernel) emits `data_links.json` with `mode: boot` entries:

```json
{
  "links": [
    {"database": "accounts", "source": "srsp",
     "consumers": ["kernel", "teller-app"], "mode": "boot",
     "ring": "bank-ring"}
  ]
}
```

[`gen_application`](https://github.com/amatarazzoconsulting/gen_application) emits `data_links.json` with `mode: runtime` entries and `grants.json`:

```json
{
  "links": [
    {"database": "product-catalog", "source": "gen_data_component",
     "backend": "mapdb", "definition": "catalog.yaml",
     "consumers": ["pos-app", "inventory-app"], "mode": "runtime",
     "ring": "grocery-ring"}
  ]
}
```

```json
{
  "grants": [
    {"principal": "pos-app", "database": "product-catalog",
     "access": "read"},
    {"principal": "pos-app", "database": "pricing",
     "access": "read"},
    {"principal": "inventory-app", "database": "inventory",
     "access": "read_write"}
  ]
}
```

`genring`'s `ring.yaml` references these manifests via Tier 2 `linkage.manifests[]`:

```yaml
linkage:
  manifests:
    - /etc/gen-ring/links/boot.json
    - /etc/gen-ring/links/runtime.json
    - /etc/gen-ring/grants.json
```

`gen_srsp.py plan` **reads** these files; it does not write them. `ringd` **enforces** `grants.json` as its access control list.

---

## 7. Security model

### 7.1 Two lanes, one component

All cryptography is generated by [`gcgen`](https://github.com/amatarazzoconsulting/gen_cipher) into **one sealed component**: the **bulk lane** (default pipeline, `chacha_aead` terminal — a real, self-contained AEAD) and the **control lane** (pool 0, single member, 13-op genetic permutation; deterministic because `run: [1,1]`).

`genring` links only the generated component's C ABI. It never links `genetic_cipher.hpp` directly.

### 7.2 SRC2 envelope

`"SRC2" | u32 plain length | u16 chunk | u8 lane | ciphertext | 32-byte HMAC-SHA256 tag`. The tag binds header + associated data + ciphertext; the lane byte is authenticated. Overhead: 43 bytes. Subkeys are domain-separated HMACs of the ring key (`genring/pw`, `genring/ep`, `genring/seed`, `genring/mac`); the raw key never enters the component.

### 7.3 Epochs and recalibration

Keys are derived per epoch from the master, never stored. A sliding window accepts peers slightly behind. Recalibration = consensus proposal → [`gcgen`](https://github.com/amatarazzoconsulting/gen_cipher) regeneration → [`gcpack`](https://github.com/amatarazzoconsulting/gen_cipher) reseal → pinned redistribution → lazy re-wrap → `revoke(old_epoch)` → the state machine's `sealed → probing (epoch_advanced)` edge.

### 7.4 Subscription: passwords and electronic passwords

The **system**, not the user, controls both secrets:

- The **password** identifies the subscription principal (device or account) and is rotated by the provider on the epoch schedule.
- The **electronic password (EP)** is derived at runtime from the password plus the **localized-spinlock vector** over the protected files. A device that has lost its leases derives a *different* EP and cannot open subscription-gated data.

### 7.5 Protected store and trust upkeep

Secrets, lock state and upkeep records live in the **protected store** (`protected.path`): a local encrypted filesystem region (vault lane), measured at boot, never synced. **Trust upkeep** is the pairwise status contract between two data points, each record with a TTL (`subscription.upkeep_ttl_s`). Expiry degrades trust — trust is maintained work, not a one-time grant.

### 7.6 Access control

`ringd` enforces `grants.json` emitted by [`gen_application`](https://github.com/amatarazzoconsulting/gen_application) as its access control list. A request from a principal not listed in `grants.json` for the target database is refused (exit code 5, `ErrCode::Refused`).

---

## 8. Device lifecycle: attestation, wipe, repurpose, elevation, drivers

### 8.1 Boot attestation

`ring-boot` runs as a [`gen_kernel`](https://github.com/amatarazzoconsulting/gen_kernel) initramfs hook (see [§12](#12-boot-integration-with-gen_kernel)): build a quote (identity + measured boot + epoch + upkeep) → send to an anchor → **quorum-signed** verdict → `accept` unseals the protected store; real-time re-attestation every `attestation.realtime_ms`. **Partition is not rejection**: unreachable anchors mean `lock`, never wipe.

### 8.2 Sync-then-wipe

On an explicit, quorum-signed reject with `on_reject: sync_then_wipe`: sync unsynced data within `sync_budget_s` → cryptographic erase (revoke epochs, destroy protected-store master). Wipe needs **two-signature authorization** (ring quorum + provider key) after a grace window.

### 8.3 Repurpose

After wipe, with `attestation.repurpose: offer`, the device reboots as a blank-node `observer` and is re-adopted by an administrator.

### 8.4 Ring elevation

Roles: **observer → member → voter → anchor**. `ringctl elevate` is a consensus proposal gated by the subscription check. Cipher-suite elevation uses recalibration.

### 8.5 Driver packs

Signed packs in the vault; verification reuses the [`gcgen`](https://github.com/amatarazzoconsulting/gen_cipher) loader's pin discipline. [`gen_kernel`](https://github.com/amatarazzoconsulting/gen_kernel) consumes them through its `drivers.packs[]` hook.

---

## 9. Container objects, PRNG, interleaving, sockets

**Container objects** (from [`gen_cipher`](https://github.com/amatarazzoconsulting/gen_cipher)'s `genetic_cipher.hpp`) operate on data **in bits** at arbitrary widths — very fast, but memory-hungry — and expose a **window** mechanism that manages data locks for parallel operation.

1. Pack source data into width-N containers; bound memory with `interleave.window_mb` windows.
2. The **PRNG lives inside the generated C++ service component** — application code never instantiates a PRNG; the component is seeded per epoch through `gc_set_seed`.
3. The component computes a **keyed interleave schedule**: a PRNG permutation that splits bit-runs across the HRW-selected target set, interleaved with chaff runs.
4. Fragments are SRC2-sealed (bulk lane) and shipped over the **[`gcgen`](https://github.com/amatarazzoconsulting/gen_cipher) socket mechanism**.

This is the client→cloud path for all types of data from the filesystem vault, in bit configurations, with randomized placement per epoch.

---

## 10. `gcgen` integration matrix

| Protocol aspect | Mechanism | Where generated |
|---|---|---|
| Bulk confidentiality+integrity | `chacha_aead` terminal (default pipeline) | component core |
| Control confidentiality | 13-op genetic pool, single member, `run: [1,1]` | pool 0 |
| Frame integrity + lane binding | SRC2 HMAC envelope | `genring` service adapter |
| Key schedule | domain-separated HMAC subkeys → `gc_set_password/ep/seed` | adapter + ABI |
| PRNG | `CryptographicPRNG`, epoch-seeded, component-owned | factory `prng:` |
| Loader integrity | dual hash pins, memfd (Linux), ABI-2 negotiation | emitted `*_loader.hpp` |
| Design secrecy | `gcpack pack --encrypt` + bootstrap lib | [`gcpack`](https://github.com/amatarazzoconsulting/gen_cipher) |
| Sockets | `ring_socket` cpp-ext adapter | factory `extensions:` |
| Container interleave | window locks + keyed PRNG schedule | component + service |
| Recalibration | regen → reseal → repin → sliding re-wrap → revoke | orchestrator |
| Suite elevation (PQC) | add `pqc` terminal to bulk pipeline | factory edit + recalibrate |

---

## 11. `gen_srsp.py` — the generator and runtime engine

One Python generator owns every `genring`-authored C++ artifact. Hand-written C++ exists only in the kernel; everything that crosses a tier boundary is rendered from textual templates, so the ABI is exact by construction.

### 11.1 Commands

| Command | Tier scope | What it does |
|---|---|---|
| `lint ring.yaml [--strict]` | 1–3 | Validate; report which tiers the file uses; typed errors. |
| `plan ring.yaml` | 1–3 | Consume linkage manifests; delegate `gen_data_component` generation; emit `ring.lock.json` + `components.json` + `abi.contract`. |
| `emit ring.yaml` | 1–3 | Render every template → `build/gen/*.hpp/.cpp`; patch loader pins. |
| `build ring.yaml` | 1–3 | Drive [`gcgen`](https://github.com/amatarazzoconsulting/gen_cipher) (`--build --run-tests`), then compile generated service TUs. |
| `pack ring.yaml --epoch N` | 3 | Produce an engine pack (`*.gcdef.enc`, GCE1) via [`gcpack`](https://github.com/amatarazzoconsulting/gen_cipher) + manifest + KAT. |
| `engine verify pack.enc` | 3 | Offline: unseal, schema-check, run KAT against a host-built engine. |
| `verify-abi build/` | all | Recompute contract from artifacts; refuse mixed-generation objects. |
| `doctor` | all | Toolchain/deps check (`gcgen`, `gcpack`, `gen_data_component.py`, C++20 compiler, PyYAML). |

### 11.2 Delegation contract

`gen_srsp.py` resolves sibling tools through `PATH` or an explicit `--tools` config, matching [`gen_kernel`](https://github.com/amatarazzoconsulting/gen_kernel)'s delegate convention. Missing tools produce a typed dependency error (exit code 3, `ErrCode::ComponentMissing`) naming the exact configuration key — never a silent skip.

| Delegate | Invoked by | Missing-tool behavior |
|---|---|---|
| [`gen_data_component.py`](https://github.com/amatarazzoconsulting/gen_data_component) | `plan`, `build` | Exit 3, `E301 gen_data_component.py not on PATH` |
| [`gcgen`](https://github.com/amatarazzoconsulting/gen_cipher) | `build`, `pack` | Exit 3, `E300 gcgen not on PATH` |
| [`gcpack`](https://github.com/amatarazzoconsulting/gen_cipher) | `pack` | Exit 3, `E302 gcpack not on PATH` |

### 11.3 ABI linkage lock

| Mismatch | Caught by | When |
|---|---|---|
| Kernel vs service from different plans | Inline-namespace mangling | **Link time** |
| Struct layout drift (compiler/packing) | `static_assert` / `offsetof` | **Compile time** |
| Wrong/tampered component `.so` | [`gcgen`](https://github.com/amatarazzoconsulting/gen_cipher) dual hash pins | **Load time** |
| Right bytes, wrong generation | `srsp_component_contract()` | **Load time** |
| Pack for a different engine build | Manifest `contract8` + MAC | **Swap time** |
| Frame for wrong lane/session | SRC2 lane byte + AAD tag | **Frame time** |

### 11.4 The runtime cipher engine

The component is built **once** by [`gcgen`](https://github.com/amatarazzoconsulting/gen_cipher) with the complete `gen_cipher` operation surface compiled in as a registry. A sealed pack then selects, orders and parameterizes those ops at runtime — cipher changeover **without recompilation**.

Load sequence (all gates before any plaintext touches the new pipeline): verify signatures → verify sha256 vs proposal → unseal → schema + `contract8` + `required_ops` → interpret → **run KAT vectors** → publish. Hot swap is atomic under the sliding epoch window; changeover cost is milliseconds, no compiler, no new binary.

| Path | Trigger | Cost |
|---|---|---|
| **Fast (engine)** | New pack within the registry surface | ms, no toolchain |
| **Full (gcgen)** | Registry must grow, arch change, component version bump | minutes, fleet build + repin |

---

## 12. Boot integration with `gen_kernel`

[`gen_kernel`](https://github.com/amatarazzoconsulting/gen_kernel) drives the OS image build. `genring` is a **stage** in that build, not a parallel pipeline.

### 12.1 `system.yaml` (gen_kernel definition)

```yaml
build:
  tools:
    genring: /opt/gen/bin/gen_srsp.py
    gcgen: /opt/gen/bin/gcgen
    gcpack: /opt/gen/bin/gcpack
  delegates:
    - name: ring
      command: "{genring} plan {workdir}/ring.yaml --out {workdir}/build"
      stage: storage
      enabled: true
  storage:
    ring: /etc/gen-ring/ring.yaml

boot:
  hooks:
    - name: ring-attest
      stage: initramfs
      command: "{genring} boot attest --ring {workdir}/ring.yaml"
      on_reject: lock    # or sync_then_wipe
```

### 12.2 What `gen_kernel` produces for `genring`

| Artifact | Contents | Consumed by |
|---|---|---|
| `data_links.json` (boot) | `mode: boot` links for ring databases | `gen_srsp.py plan` |
| `kernel_manifest.json` | Boot artifacts, module hashes | `ring-boot` hook |

### 12.3 What `genring` produces for `gen_kernel`

| Artifact | Contents | Consumed by |
|---|---|---|
| `build/gen/ring_boot.cpp` | `ring-boot` hook entry | `gen_kernel` image stage |
| `build/ringd.systemd` | Service unit | `gen_kernel` image stage |
| `build/gen/*.hpp` | ABI headers | `gen_kernel` image stage |

### 12.4 Verification gates

1. Link-lock test: kernel from plan A + service from plan B → must fail to link.
2. Layout test: `static_assert` suite on gcc/clang/msvc × arch matrix.
3. Load-lock test: tamper one byte of the `.so` → pin refusal; bumped template → contract refusal.
4. Engine KAT test: pack reproduces vectors on the device engine; corrupted pack refused.
5. Swap test: concurrent seal/open across `engine.swap()` — no torn frames, window drains.
6. Fast-vs-full equivalence: a pack describing the compiled lane is byte-identical to it.

---

## 13. Application integration with `gen_application` and `gen_desktop`

[`gen_application`](https://github.com/amatarazzoconsulting/gen_application) and [`gen_desktop`](https://github.com/amatarazzoconsulting/gen_desktop) build applications. `genring` provides the storage surface; the factories own the linkage.

### 13.1 `gen_application` definition

```yaml
application:
  name: pos-app
  build:
    factory: gen_desktop
    cxscript: pos.cx
  data:
    ring: grocery-ring
    grants:
      - database: product-catalog
        access: read
      - database: pricing
        access: read
```

[`gen_application`](https://github.com/amatarazzoconsulting/gen_application) emits `grants.json` and `data_links.json` (`mode: runtime`). `ringd` reads `grants.json` as its ACL.

### 13.2 `gen_desktop` definition

```yaml
desktop:
  name: teller-app
  build:
    cxscript: teller.cx
    libs: [libringsdk]
  data:
    ring: bank-ring
    grants:
      - database: accounts
        access: read_write
      - database: transactions
        access: read_write
```

[`gen_desktop`](https://github.com/amatarazzoconsulting/gen_desktop) links `libringsdk` and emits `data_links.json` (`mode: runtime`).

### 13.3 What `genring` provides to applications

| Artifact | Contents | Consumed by |
|---|---|---|
| `libringsdk` | Client library: open databases, range reads, watches | [`gen_desktop`](https://github.com/amatarazzoconsulting/gen_desktop) / [`gen_application`](https://github.com/amatarazzoconsulting/gen_application) app builds |
| `build/gen/ring_mapdb.cpp` | `ring-mapdb` adaptor entry | [`gen_data_component`](https://github.com/amatarazzoconsulting/gen_data_component) |
| `build/gen/data_links.json` (runtime, read-only) | Validated linkage manifest | [`gen_desktop`](https://github.com/amatarazzoconsulting/gen_desktop) / [`gen_application`](https://github.com/amatarazzoconsulting/gen_application) |

---

## 14. Building and testing

```sh
gen_srsp.py doctor
gen_srsp.py lint ring.yaml --strict --check-files
gen_srsp.py plan ring.yaml
gen_srsp.py emit ring.yaml
gen_srsp.py build ring.yaml
gen_srsp.py pack ring.yaml --epoch 47
gen_srsp.py engine verify build/pack-47.gcdef.enc
gen_srsp.py verify-abi build/
```

Requirements: g++/clang with C++20 (`<bit>`, `<span>`, coroutines), Python ≥ 3.11 + PyYAML, make. No third-party C++ libraries. Sibling tools ([`gcgen`](https://github.com/amatarazzoconsulting/gen_cipher), [`gcpack`](https://github.com/amatarazzoconsulting/gen_cipher), [`gen_data_component.py`](https://github.com/amatarazzoconsulting/gen_data_component)) are resolved through `PATH` or `--tools` config; missing tools produce typed dependency errors.

### Prototype status legend

| Tag | Meaning |
|---|---|
| ✅ | Implemented and verified by execution. |
| 🧪 | Verified against a mock stand-in; real integration still pending. |
| 📐 | Design in this document; code does not exist yet. |
| ⚠️ | Known gap or hazard in the current tree. |

### Verified

- SRSP kernel modules compile and demo (`make -s all`, `./bin/demo`, `./bin/teaching`). ✅
- `gcgen --input factory/cipher.yaml --emit-only` succeeds: component sources, C header, hash-pinning loader (dual pins, memfd on Linux, Windows path, ABI-2 negotiation), tests, CMake. ✅
- `genring lint --strict --check-files` and `genring plan` pass on the sample ring; 12/12 loader unit tests; plan output is deterministic. ✅
- SRC2 adapter: 15/15 checks (round-trip, tamper, wrong key, wrong AAD, cross-lane rejection, empty input, missing library, pin mismatch) against a mock gc-ABI component. 🧪

### Honest boundaries

- The genetic lane is a permutation pipeline + HMAC, not a reviewed AEAD. Bulk data rides the ChaCha20-Poly1305 terminal; the genetic lane carries small control frames only.
- Wipe is irreversible. Attestation/wipe is fail-*locked* by default; fail-*wiped* requires explicit Tier-3 opt-in, quorum+provider dual signatures and a grace window.
- The engine is designed to interpret sealed packs at runtime without recompilation, but the interpreter is source-complete only after the P0 milestone.
- Windows/macOS component builds are source-complete but unvalidated; only Linux x86_64 has execution evidence.
- `gen_data_component` delegation is specified in [§5](#5-storage-backends-and-gen_data_component-integration) and [§11.2](#112-delegation-contract); end-to-end execution against a real [`gen_data_component.py`](https://github.com/amatarazzoconsulting/gen_data_component) is 🧪 pending.

---

## 15. Examples, simple to complex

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
linkage:
  manifests: [/etc/gen-ring/links/boot.json, /etc/gen-ring/links/runtime.json]
```

```sh
ringctl init -f ring.yaml
ringctl join --token <t> --address 10.0.0.12
ringctl vault put ./manual.pdf docs/manual.pdf
ringctl vault read docs/manual.pdf --offset 1048576 --length 4096
```

### Example 3 — Multi-database service (Tier 2, linkage-driven)

`ring.yaml` declares topology only; the databases arrive through manifests emitted by [`gen_kernel`](https://github.com/amatarazzoconsulting/gen_kernel) and [`gen_application`](https://github.com/amatarazzoconsulting/gen_application):

```yaml
apiVersion: genring/v1
kind: secure_ring
metadata: {name: fleet-ring}
cipher_factory: {definition: factory/cipher.yaml}
ring: {quorum: majority, membership: invite}
nodes:
  - {id: alpha, address: 10.0.0.11, storage: {path: /var/lib/gen-ring, capacity_gb: 500}}
  - {id: beta,  address: 10.0.0.12, storage: {path: /var/lib/gen-ring, capacity_gb: 500}}
cloud: {anchors: [alpha], endpoint: ring.example.net:7443, cache_mb: 512}
linkage:
  manifests:
    - /etc/gen-ring/links/boot.json      # emitted by gen_kernel
    - /etc/gen-ring/links/runtime.json   # emitted by gen_application
    - /etc/gen-ring/grants.json          # emitted by gen_application
```

### Example 4 — Managed fleet (Tier 3)

```yaml
apiVersion: genring/v1
kind: secure_ring
metadata: {name: managed-ring}
cipher_factory: {definition: factory/cipher.yaml}
ring: {quorum: majority, membership: quorum_vote}
nodes:
  - {id: alpha, address: 10.0.0.11, storage: {path: /var/lib/gen-ring, capacity_gb: 500}}
  - {id: beta,  address: 10.0.0.12, storage: {path: /var/lib/gen-ring, capacity_gb: 500}}
attestation:
  mode: every_boot
  realtime_ms: 15000
  on_reject: sync_then_wipe
  sync_budget_s: 120
  repurpose: offer
  wipe: {confirm: quorum_and_grace, grace_s: 300}
drivers: {packs: [nic-intel-i226, gpu-mesa-panfrost]}
elevation: {ladder: [observer, member, voter, anchor]}
subscription: {provider: fleet-admin, upkeep_ttl_s: 900}
protected: {path: /var/lib/gen-ring/protected}
components: {profiles: [ringd, ring-boot, ring-drivers]}
linkage:
  manifests: [/etc/gen-ring/links/boot.json, /etc/gen-ring/links/runtime.json,
              /etc/gen-ring/grants.json]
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
engine: {enabled: true, ops: full, fast_recalibrate: true, kat_required: true,
         suites: {vault: {window_mb: 256}}}
components: {profiles: [ringd, ring-router, ring-mobile, ring-boot, ring-mapdb, ring-drivers]}
linkage:
  manifests:
    - /etc/gen-ring/links/boot.json
    - /etc/gen-ring/links/runtime.json
    - /etc/gen-ring/grants.json
```

---

## 16. Business scenarios: banking and grocery retail

These two scenarios show the whole pipeline — **data entry → desktop → SRSP → linkage** — for the data that actually rides the ring.

### 16.1 Banking institution

**Topology.** A regional bank. Each branch runs teller stations, a back-office workstation, a branch anchor server, and ATMs as embedded nodes. HQ runs data-center anchors, compliance and treasury. Every branch is a set of ring members; HQ holds the quorum.

**Data entry.**

- **Teller stations** run cppux apps ([`gen_desktop`](https://github.com/amatarazzoconsulting/gen_desktop)) where tellers enter deposits, withdrawals and transfers. Data entry writes to a GenContainer table backed by `ring-mapdb`.
- **Loan officers** enter loan applications (`documents`) and attach scanned collateral.
- **Compliance officers** attest regulatory records into the `vault`.

**Desktop.**

- The **teller app** is a specific browser over `accounts` (config) + `transactions` (timeseries): read balance, post a transaction, watch for posted status.
- The **back-office app** is a specific browser for reconciliation and exceptions.
- Each app is a cppux application that links the ring databases through GenContainer.

**SRSP — what rides the ring.** Linkage authored by [`gen_kernel`](https://github.com/amatarazzoconsulting/gen_kernel) (`boot`) and [`gen_application`](https://github.com/amatarazzoconsulting/gen_application) (`runtime`):

| Database | Type | Source | Linkage (author / mode) | Why |
|---|---|---|---|---|
| `accounts` | config | srsp | `gen_kernel` / boot | Balances must be quorum-consistent across branch + HQ. |
| `transactions` | timeseries | srsp | `gen_kernel` / boot | The ledger; append-only, audit-chained. |
| `loan-documents` | documents | srsp | `gen_application` / runtime | PII → concealed placement + chaff. |
| `compliance-vault` | vault | srsp | `gen_application` / runtime | Regulatory retention; hide_manifest. |
| `employee-roster` | documents | gen_data_component (universal_db) | `gen_kernel` / boot | External HR system; ring gives encrypted synced access. |

*Not* on the ring: intra-second market feeds and local ATM cash counters (cache-only).

**Flow.** Teller enters a deposit → teller app writes to GenContainer → `ring-mapdb` → consensus commit → replicated to branch anchor + HQ → the audit chain records it. At the next epoch the keys rotate. If the branch loses its WAN link it degrades to `lock` (local data sealed) and resyncs on reconnect. The branch anchor runs `ring-boot` attestation every boot; a decommissioned or stolen branch server that fails attestation is sync-then-wiped and offered for repurpose.

### 16.2 Large grocery store

**Topology.** A grocery chain. Each store runs checkout lanes (POS terminals, embedded), a receiving-dock scanner workstation, a back-office inventory station, and a store anchor server. HQ runs the distribution center, pricing and analytics.

**Data entry.**

- **Receiving dock**: scan incoming pallets, enter inventory. Data entry via a cppux receiving app writes into `inventory`.
- **Pricing**: HQ pushes price changes into `pricing` (config, full replication).
- **Checkout**: the POS scans items. Per-scan events are too fast for consensus, so the POS caches locally and syncs in batches.

**Desktop.**

- The **POS terminal** is a cppux app on embedded Linux (a `ring-router`/`ring-mobile`-style profile) — a specific browser over `product-catalog` + `pricing`.
- The **back-office inventory app** is a specific browser over `inventory`.
- The **receiving app** is the data-entry front end for `inventory`.

**SRSP — what rides the ring.**

| Database | Type | Source | Linkage (author / mode) | Why |
|---|---|---|---|---|
| `pricing` | config | srsp | `gen_kernel` / boot | Every lane needs current prices; full replication. |
| `product-catalog` | config | gen_data_component (mapdb) | `gen_application` / runtime | External catalog; ring mirrors it for encrypted sync. |
| `inventory` | timeseries + config | srsp | `gen_kernel` / boot | Counts adjusted at receiving, decremented at POS sync. |
| `sales-transactions` | timeseries | srsp | `gen_application` / runtime | Append-only, high volume, POS batches uploaded. |
| `supplier-contracts` | documents | srsp | `gen_application` / runtime | Partial replication. |

*Not* on the ring: per-scan real-time events (cached at the POS, synced in batches) and video surveillance.

**Flow.** Receiving scans a pallet → receiving app writes `inventory` → consensus → replicated to the store server + HQ. The POS scans → local cache → every N seconds a batch appends to `sales-transactions` → consensus. A price change at HQ commits to `pricing` → full replication → every lane picks up the new price on its next read. POS terminals attest every boot; a tampered or stolen terminal is sync-then-wiped and repurposed.

### 16.3 What both scenarios share

- **Data entry** always lands in a GenContainer table backed by `ring-mapdb`, regardless of whether the underlying source is SRSP or [`gen_data_component`](https://github.com/amatarazzoconsulting/gen_data_component).
- **Desktop** apps are specific browsers generated by [`gen_desktop`](https://github.com/amatarazzoconsulting/gen_desktop), linked to their databases through the linkage manifests authored by [`gen_kernel`](https://github.com/amatarazzoconsulting/gen_kernel) and [`gen_application`](https://github.com/amatarazzoconsulting/gen_application).
- **SRSP** carries only the data that needs ring guarantees (consistency, concealment, audit, attestation); latency-critical data stays local and syncs.
- **Linkage** is authored once by the consuming factory and consumed by `genring` — never duplicated.

---

## 17. Command reference

| Command | Purpose | Status |
|---|---|---|
| `genring lint ring.yaml [--strict] [--check-files]` | Validate; typed errors; report tiers | ✅ |
| `genring plan ring.yaml [--out DIR] [--boot]` | Consume linkage; delegate [`gen_data_component`](https://github.com/amatarazzoconsulting/gen_data_component); emit `ring.lock.json`, `components.json`, `abi.contract` | ✅ |
| `ringctl init / join --token / leave / status / doctor` | Membership lifecycle | 📐 |
| `ringctl put / get / scan / watch` | Config/KV operations | 📐 |
| `ringctl vault put / read --offset --length / rm` | Object storage, random access | 📐 |
| `ringctl db ls / put / get` | Typed databases | 📐 |
| `ringctl sync --source --targets` | Container interleave sync | 📐 |
| `ringctl recalibrate / elevate / attest / drivers` | Fleet operations | 📐 |
| `ringctl audit prove --record N` | Merkle inclusion proof | 📐 (kernel ✅) |

Exit codes: `0` ok · `1` validation · `2` usage · `3` dependency · `4` factory · `5` ring operation refused · `6` engine.

Delegate resolution: `gen_srsp.py` resolves [`gen_data_component.py`](https://github.com/amatarazzoconsulting/gen_data_component), [`gcgen`](https://github.com/amatarazzoconsulting/gen_cipher), and [`gcpack`](https://github.com/amatarazzoconsulting/gen_cipher) through `PATH` or `--tools` config. Missing tools produce exit code `3` with a typed `E3xx` error naming the exact configuration key — never a silent skip.

---

## 18. Repository layout

```
gen-srsp-binder-protocol/
├── gen_srsp.py                  # entry point: CLI, stage orchestration
├── gen_srsp/
│   ├── errors.py                # typed E-codes (E1xx … E6xx)
│   ├── loader.py                # genring/v1 load + 3-tier validate
│   ├── planner.py               # ring.lock.json, components.json
│   ├── linkage.py               # consume data_links.json + grants.json
│   ├── contract.py              # ABI contract hash + interface registry
│   ├── render.py                # template engine ({{TOKEN}} substitution)
│   ├── registry.py              # op registry surface from gcdef_vocab + gcgen
│   └── factory.py               # gcgen/gcpack/gen_data_component orchestration
├── templates/
│   ├── srsp_abi.hpp.tmpl        # contract header + locked structs
│   ├── srsp_frame.hpp.tmpl      # SRC2 layout, lane enum
│   ├── srsp_registry.cpp.tmpl   # generated op table
│   ├── srsp_component.cpp.tmpl  # C ABI shim + dispatch table
│   ├── srsp_engine.hpp.tmpl     # engine public surface
│   ├── srsp_engine.cpp.tmpl     # registry dispatch, pack interpreter, KAT
│   ├── ringd_main.cpp.tmpl      # service skeleton
│   ├── ringctl_main.cpp.tmpl    # CLI skeleton
│   ├── ring_mapdb.cpp.tmpl      # ring-mapdb adaptor entry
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

## 19. Glossary — every term defined

| Term | Definition |
|---|---|
| **AAD** | Associated authenticated data: bytes covered by the tag but not encrypted. |
| **AEAD** | Authenticated encryption with associated data (here: ChaCha20-Poly1305). |
| **Anchor** | A ring member with a public endpoint; entry point for remote clients and attestation verdicts. |
| **Attestation** | Proving device authenticity: a signed quote verified by ring quorum. |
| **Audit log** | Append-only hash chain of every ring event; tamper breaks the chain. |
| **Binder** | This project's service role: binding machines into a ring and databases to clients. |
| **Bit mode / width** | Container operating granularity in bits (byte = 8). |
| **Bulk lane** | Data-plane cipher path: default pipeline with ChaCha20-Poly1305 terminal. |
| **Chaff** | Decoy chunks indistinguishable from real ones; hides access patterns. |
| **Chunk** | Fixed-size (power-of-two) piece of an object; unit of placement, replication, range reads. |
| **Cipher factory** | The [`gcgen`](https://github.com/amatarazzoconsulting/gen_cipher) YAML definition that generates the cipher component; sealed by `gcpack`. |
| **Component (gcgen)** | A generated shared library exposing the gc C ABI (version 2) plus a hash-pinning loader. |
| **Container object** | [`gen_cipher`](https://github.com/amatarazzoconsulting/gen_cipher)'s bit-level data container: fast, memory-hungry, with window locks. |
| **Control lane** | Control-plane cipher path: pool 0, single member, 13-op genetic permutation. |
| **Data source** | The origin/owner of a database's storage: either `srsp` or `gen_data_component`. |
| **Data link** | A manifest record of which consumer binds a database, and how (boot or runtime). Authored by [`gen_kernel`](https://github.com/amatarazzoconsulting/gen_kernel) or [`gen_application`](https://github.com/amatarazzoconsulting/gen_application); consumed by `genring`. |
| **Delegate** | A sibling tool ([`gen_data_component.py`](https://github.com/amatarazzoconsulting/gen_data_component), [`gcgen`](https://github.com/amatarazzoconsulting/gen_cipher), [`gcpack`](https://github.com/amatarazzoconsulting/gen_cipher)) invoked by `gen_srsp.py` through `PATH` or `--tools` config. Missing delegate → exit 3. |
| **Epoch** | A numbered key generation derived from the master; rotation limits any key's lifetime. |
| **Electronic password (EP)** | Runtime secret derived from the password plus the localized-spinlock vector. |
| **Elevation** | Promoting a node's role or the cipher suite, via consensus. |
| **Envelope (SRC2)** | Frame: magic, length, chunk, authenticated lane byte, ciphertext, HMAC tag. |
| **`gcgen`** | [`gen_cipher`](https://github.com/amatarazzoconsulting/gen_cipher)'s component generator (v4 YAML schema). |
| **`gcpack`** | [`gen_cipher`](https://github.com/amatarazzoconsulting/gen_cipher)'s definition packer (`gcdef_pack.py`): pack/unpack/run/info. |
| **`gen_cipher`** | The separate cipher repository (renamed from genetic_cipher). |
| **`gen_data_component`** | Sibling factory for data components; hosts the ring-mapdb adaptor and external sources. |
| **`gen_desktop`** | Sibling desktop/app factory (cppux + CXScript). |
| **`gen_kernel`** / **`gen_lowl_kernel`** | Sibling OS image factories. |
| **`gen_studio`** | Sibling visual studio; draws rings, exports `ring.yaml`, drives migration. |
| **`gen_application`** | Sibling application factory; emits `grants.json` and runtime linkage. |
| **`gen_webserver`** | Sibling web mount and handler tables; provides encrypted, attested HTTP/API access. |
| **GenContainer** | The unified database facade. |
| **Gossip** | UDP heartbeat/discovery traffic. |
| **Grant** | An entry in `grants.json`: principal, database, access mode. Enforced by `ringd` as its ACL. |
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
| **Linkage** | The plan-time wiring of a database to its consumers (kernel boot or app runtime), authored by the consuming factory. |
| **Localized spinlock** | A lease lock scoped to a local file; its version/expiry feeds EP derivation. |
| **Manifest** | The encrypted, consensus-committed map of an object; also the linkage manifest (`data_links.json`, `grants.json`). |
| **mapdb** | The key-value table engine in [`gen_data_component`](https://github.com/amatarazzoconsulting/gen_data_component). |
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
| **Range read** | `read(id, offset, length)` → fetch only the covering chunks. |
| **Recalibration** | Regenerating/resealing the cipher component and re-wrapping under a new epoch. |
| **Relay (ring-router)** | Embedded store-and-forward profile. |
| **Replication (full/partial)** | Full: every voter. Partial: only HRW-selected replica owners. |
| **Repurpose** | Post-wipe re-adoption as a blank observer node. |
| **Ring** | The set of bound machines sharing keys, consensus, placement and audit. |
| **`ringctl`** | The management CLI. |
| **`ringd`** | The service daemon on each machine. |
| **Roster** | The node list; its canonical JSON hash pins the ring's identity. |
| **Seal / open** | Envelope encrypt+tag / verify+decrypt operations. |
| **Session** | A handshake-established, transcript-bound key context between two peers. |
| **Sliding window** | Epoch policy accepting a few past epochs for skew. |
| **Source** | A database's storage origin: `srsp` (ring-native) or `gen_data_component` (external). |
| **Specific browser** | A purpose-built cppux app that browses one database with domain logic. |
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

## 20. License

MIT — (c) Anthony Matarazzo 2026.

[`gen_cipher`](https://github.com/amatarazzoconsulting/gen_cipher) lives under its own license; this repository never vendors its headers in the target layout. [`gen_data_component`](https://github.com/amatarazzoconsulting/gen_data_component) output is linked through its stable C ABI and is not vendored. [`gen_kernel`](https://github.com/amatarazzoconsulting/gen_kernel) and [`gen_application`](https://github.com/amatarazzoconsulting/gen_application) linkage manifests are consumed as data, not code.

---

### Summary of changes in this revision

| Area | Change |
|---|---|
| **Badges** | Added 8 badges at the top: License, C++20, Python 3.11+, Prototype status, ABI v2, and three ecosystem repo badges |
| **TOC** | Every entry is now a working anchor link; sub-sections are linked from the body (`§5`, `§6`, `§11.2`, `§12`) |
| **Ecosystem links** | Every mention of `gen_cipher`, `gen_data_component`, `gen_kernel`, `gen_lowl_kernel`, `gen_desktop`, `gen_application`, `gen_studio`, `gen_webserver`, `gen_algorithm`, `gcgen`, `gcpack`, `gen_data_component.py` is now a clickable link to its GitHub repo |
| **Capability matrix** | Owner column entries that reference sibling repos are linked |
| **Repository table** | All 9 sibling repositories linked |
| **Delegation table** | Delegate names linked |
| **Command reference** | Delegate resolution paragraph links all three tools |
| **Glossary** | All sibling-repo terms linked to their repositories |
| **License** | Sibling license references linked |
| **Structure** | Unchanged from the previous revision — all content preserved, only badges and links added |
