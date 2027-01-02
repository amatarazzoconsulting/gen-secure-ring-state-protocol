# genring — Runtime-configured SRSP component

**A header-first C++20 component for machine-bound rings, secure runtime configuration, and published component contracts.**

`genring` is designed as a reusable component, not a source-code generator. The C++ implementation is delivered through stable headers and the project's existing object/build framework. Feature selection, lane configuration, operation pipelines, and role profiles are supplied as validated runtime configuration. The component does **not** generate `.cpp.tmpl`, `.hpp.tmpl`, or profile-specific C++ source files.

> Status: architecture and starter interface package. The headers define the proposed public contract and safe configuration boundary; they do not claim to implement a production consensus protocol, cryptographic primitive, attestation provider, or distributed store. Those implementations must be supplied by the linked object framework and verified by the conformance tests described below.

## Design goals

- Build one C++20 component from public headers and existing object-framework objects.
- Keep the public API stable while allowing an authorized operator to change runtime policy.
- Publish every supported operation through a versioned component method table.
- Bind configuration to a full contract hash, ABI versions, registry digest, and policy generation.
- Reject unsigned, stale, incompatible, over-privileged, or unknown configuration before activation.
- Expose Python glob-style API selection without allowing globs to become code, filesystem, or module-loading instructions.
- Keep management, control, data, and factory responsibilities separate.

## Architecture

```text
Management plane
  ringctl / gen_studio / CXScript / Python SDK
                   |
                   | authenticated local IPC or SDK calls
                   v
Control plane     ringd
  membership | consensus | attestation | lifecycle FSM | trust upkeep
                   |
                   v
SRSP component contract (ABI 3)
  component descriptor + exported method table + capability registry
                   |
                   v
Data plane
  frame codec | lane pipelines | operation registry | pack interpreter
  object store | container windows | database facade | interleave policy
                   |
                   v
Existing object framework + gc component (gc ABI 2)

Build time: CMake / existing object framework / headers / linked objects
Runtime: signed ring.yaml-derived policy document + sealed engine pack
```

The factory remains a build and validation tool. It may produce manifests and signed configuration artefacts, but it does not render C++ source. `ring.lock.json`, `components.json`, `data_links.json`, and the ABI contract are metadata artefacts, not generated C++ translation units.

## Component boundaries

| Component | Responsibility | Boundary |
|---|---|---|
| `genring::contract` | ABI identity, method descriptors, capabilities, contract digest | Public C++ headers and C ABI table |
| `genring::config` | Parse/validate immutable runtime policy | Authenticated configuration bytes |
| `genring::frame` | SRC2 frame contract and lane selection | Codec implementation supplied by linked objects |
| `genring::engine` | Pipeline selection, pack validation, generation swap | Operation registry and engine provider |
| `genring::kernel` | Membership, handshake, consensus, key epochs, audit, state machine | Existing SRSP kernel objects |
| `genring::storage` | Object placement, chunking, container windows, database facade | Storage provider interface |
| `genring::transport` | TCP/UDP transport abstraction | Injected transport provider |
| `genring::service` | `ringd` composition and lifecycle | Service façade |
| `genring::adaptor` | mapdb, router, mobile, boot integrations | Public SDK or authenticated IPC |
| `genring::python` | Glob-style discovery and invocation façade | Published method names only |

Dependency direction is one-way: adaptors and service code depend on public component interfaces; the engine does not depend on `ringd`; the SRSP kernel does not depend on adaptors; the Python layer calls the published API and never reaches into private C++ symbols.

## Header-first build model

The component is compiled from headers plus existing object-framework implementations. Header-only code should be limited to ABI types, templates, small inline helpers, and declarations. Heavy implementations (cryptography, sockets, consensus, persistence) remain in the linked object framework or provider objects. A deployment can package the result as a static library, shared library, or host-loaded component without maintaining generated C++ templates.

Example CMake integration:

```cmake
cmake_minimum_required(VERSION 3.20)
project(genring_component LANGUAGES CXX)

add_library(genring_component INTERFACE)
target_include_directories(genring_component INTERFACE
    ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_features(genring_component INTERFACE cxx_std_20)

# Link the existing object-framework targets in the consuming project.
# target_link_libraries(ringd PRIVATE genring_component srsp_kernel gc_component)
```

If the object framework requires a concrete binary target, create a thin host/adapter translation unit in the consuming project; it should only bind existing provider objects to the published method table. It must not be generated from configuration.

## Published component contract

The public ABI is more than a header hash. It contains:

1. **Protocol version** — wire-format compatibility (SRC2).
2. **SRSP kernel ABI** — currently proposed as `3`.
3. **gc component ABI** — currently proposed as `2`; independent from SRSP ABI.
4. **Contract digest** — full 256-bit digest covering public method IDs and signatures, capability registry, wire contract, and ABI versions.
5. **Method table** — stable IDs, version, flags, and function pointers for every exposed operation.
6. **Capability registry digest** — binds runtime configuration to the operation names and semantics available in the binary.

The C-linkage entry point `genring_component_query()` returns a descriptor and method table. The table is versioned and sized so newer consumers can reject incompatible layouts safely. The C++ inline namespace is not the sole ABI lock; runtime contract verification is mandatory at every dynamic component boundary.

See [`include/genring/contract.hpp`](include/genring/contract.hpp).

## Runtime configuration and secure activation

Runtime configuration replaces template-time feature injection. A configuration document describes enabled capabilities, profiles, lane policies, operation pipelines, storage policy, transport policy, and attestation requirements. The loader must:

1. Enforce a strict schema and size/depth limits.
2. Canonicalize the document before digesting or signing.
3. Verify the signature against an explicitly trusted signer and policy.
4. Check the full contract digest, protocol version, SRSP ABI, gc ABI, and registry digest.
5. Check authorization for every requested capability and operation.
6. Reject unknown fields where the schema version requires strictness.
7. Validate epoch and anti-rollback sequence against trusted persistent state.
8. Construct a candidate immutable runtime generation.
9. Run known-answer tests and provider health checks.
10. Atomically publish the complete generation only after every check succeeds.

A failed update leaves the prior generation active. Configuration is **not** executable code. It cannot introduce new native functions, load arbitrary libraries, select arbitrary filesystem paths, or bypass the published method table. Dynamic providers, if supported by the host framework, must be explicitly allowlisted and hash-pinned by the host.

Example policy shape (illustrative; signatures are detached and not shown):

```yaml
schema: genring.runtime/v1
contract: "<full-64-hex-contract-digest>"
protocol: SRC2
srsp_abi: 3
gc_abi: 2
sequence: 42
profile: member
capabilities:
  - storage.object.read
  - storage.object.write
  - ring.membership.join
lanes:
  control:
    operations: [permute.control, authenticate.control]
  bulk:
    operations: [interleave.bulk, aead.bulk]
attestation:
  required: true
  on_reject: lock
storage:
  placement: rendezvous
  replicas: 3
```

The operation names above are examples only; a deployment must use names actually present in its compiled registry. A reversible permutation is not an authenticated-encryption construction. The production bulk lane must use a reviewed AEAD provider, and integrity must be verified before plaintext is released.

## Runtime generation and hot swap

Bulk and control pipelines, epoch window, contract digest, and policy sequence are published as one immutable `runtime_generation`. The engine performs a single atomic shared-pointer swap. This avoids a mixed state in which one lane uses the new configuration while the other still uses the old one. In-flight requests retain the generation they started with; retirement occurs after their references drain.

## Python glob-style API

The Python package offers `glob()` discovery and `call()` invocation over the **published method registry**. Globs are matched against method IDs/names and capability names, not source files or arbitrary modules.

```python
from genring import Client

ring = Client.connect("unix:///run/genring/control.sock")

# Discover API methods matching a glob pattern.
for method in ring.glob("storage.object.*"):
    print(method.name, method.capability, method.abi)

# Invoke a specific published method; authorization is enforced by ringd.
result = ring.call("storage.object.get", key=b"customer/1042")

# List all methods for a profile or inspect operation families.
ring.glob("ring.membership.*")
ring.glob("engine.pipeline.*")
```

`glob()` uses case-sensitive `fnmatch` semantics. `*` and `?` are supported; bracket character classes follow Python's `fnmatchcase`. Patterns are bounded in length and results are bounded. The client does not interpret glob strings as shell commands, paths, regular expressions, or import names. The starter Python client in this package uses an injected transport callback; the concrete authenticated IPC binding belongs to the host integration.

## Command-line surface

The proposed `gen_srsp.py` commands remain useful without source rendering:

- `lint` — validate schema, references, capability names, and security policy.
- `plan` — produce deterministic component and data-link plans.
- `emit` — emit metadata only: lock file, contract manifest, and signed runtime configuration envelope.
- `build` — invoke the existing C++ object framework and linker.
- `pack` — package a validated runtime engine pack.
- `engine` — inspect/validate engine pack metadata and KAT results.
- `verify-abi` — compare consumer, component, kernel, and gc ABI contracts.
- `doctor` — inspect provider availability and host integration.

There is deliberately no `render` command and no `.tmpl` source pipeline.

## SRC2 framing notes

The prior design specifies an 11-byte header and 32-byte authentication tag (43 bytes of stated overhead). That statement is only complete if the nonce/IV is explicitly accounted for by the protocol (for example, included in an authenticated outer envelope or safely derived from a unique epoch/sequence construction). Do not assume a 43-byte overhead is correct until nonce placement, uniqueness, AAD composition, padding, and exact serialization are normative. Do not serialize native C++ structs directly as wire bytes; encode/decode fields explicitly in the specified byte order.

## Security and operational requirements

- No secret material in ordinary configuration files or logs.
- Key material must use the project's protected key provider, with zeroization and locked-memory policy where supported.
- No unauthenticated config update or downgrade.
- No automatic wipe or repurpose on network partition, timeout, or ambiguous attestation result. Destructive action requires explicit, authenticated, quorum-authorized policy.
- Bounded frame sizes, queues, operation counts, nesting, and allocation sizes.
- Replay protection and authenticated peer identity for control operations.
- Audit every config activation, rejection, epoch transition, provider change, and lifecycle decision.
- KATs and contract checks run before a new engine generation is published.

## Suggested repository layout

```text
include/genring/
  contract.hpp       # published C ABI + method table
  runtime.hpp        # immutable runtime generation and engine interface
  config.hpp         # validated config model and verifier interfaces
  frame.hpp          # SRC2 codec contract
  registry.hpp       # operation/capability descriptors
  service.hpp        # ringd-facing service façade
  transport.hpp      # injected transport interface
  storage.hpp        # storage provider interface
python/genring/
  __init__.py
  client.py          # glob and call façade
schemas/
  runtime-v1.schema.json
examples/
  runtime-member.yaml
  component_query.cpp
  python_glob.py
docs/
  ABI.md
  SECURITY.md
  COMPONENTS.md
```

## Verification plan

Before claiming production readiness, implement and test:

- C ABI size/version negotiation and method-table compatibility.
- Contract digest reproducibility and mismatch rejection.
- Runtime config signature, authorization, anti-rollback, and strict-schema checks.
- Unknown method, unknown capability, malformed pack, oversized input, and invalid lane rejection.
- KAT failure leaves old runtime generation active.
- Atomic generation swap under concurrent bulk/control traffic.
- SRC2 serialization vectors, nonce uniqueness, AAD, truncation, tag failure, and no-plaintext-on-auth-failure.
- Three- and five-node membership/consensus tests, partitions, recovery, and epoch transitions.
- Transport backpressure, replay, rate limiting, and queue bounds.
- Boot attestation refusal and partition behavior; no destructive action without explicit quorum authorization.
- Reproducible builds using the existing object framework.

## Included assets

This archive contains the rewritten README, proposed public C++ headers, runtime schema/example, Python glob client façade, integration example, and ABI/security/component notes. It is an interface starter package, not a replacement for the repository's existing SRSP, gcgen, storage, consensus, or cryptographic implementations.
