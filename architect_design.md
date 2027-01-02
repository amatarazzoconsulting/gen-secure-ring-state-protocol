Here is the complete architecture: diagram, file inventory, and fully documented C++ class designs with every member and method, plus the listing of all C++ sources as templates.

# genring — Complete Architecture

## 1. System diagram

```
                                    MANAGEMENT PLANE
  ┌─────────────────────────────────────────────────────────────────────────────┐
  │  ringctl (CLI)        gen_studio           cloud admin      CXScript        │
  │  init join leave      (draw ring.yaml)     console          lib::ring       │
  └───────────┬─────────────────┬───────────────────┬──────────────┬────────────┘
              │                 │                   │              │
                                    CONTROL PLANE
  ┌─────────────────────────────────────────────────────────────────────────────┐
  │                          ringd  (service daemon)                            │
  │  ┌────────────┐ ┌────────────┐ ┌────────────┐ ┌────────────┐ ┌───────────┐ │
  │  │ membership │ │  consensus │ │  attestation│ │ lifecycle  │ │  trust    │ │
  │  │  manager   │ │  engine    │ │  service    │ │  FSM       │ │  upkeep   │ │
  │  └─────┬──────┘ └─────┬──────┘ └──────┬──────┘ └─────┬──────┘ └─────┬─────┘ │
  │        └──────────────┴──────────────┴──────────────┴──────────────┘       │
  │                     SRSP kernel (hand-written, links at ABI 3)              │
  └───────────┬─────────────────────────────────────────────────────────────────┘
              │ SRC2 / control lane                 │ SRC2 / bulk lane
                                    DATA PLANE
  ┌─────────────────────────────────────────────────────────────────────────────┐
  │  ┌─────────────┐  ┌──────────────┐  ┌──────────────┐  ┌────────────────┐   │
  │  │ object      │  │ container    │  │ database     │  │ interleave     │   │
  │  │ store       │  │ objects      │  │ facade       │  │ engine         │   │
  │  │ chunks+HRW  │  │ bit windows  │  │ typed DBs    │  │ PRNG schedules │   │
  │  └──────┬──────┘  └──────┬───────┘  └──────┬───────┘  └──────┬─────────┘   │
  │         └────────────────┴─────────────────┴─────────────────┘             │
  │                        cipher engine  (hot-swappable)                       │
  │  ┌───────────────────────────────────────────────────────────────────────┐ │
  │  │  engine core ── pipeline<lane> ── op registry ── pack interpreter    │ │
  │  │      │              │                 │                │              │ │
  │  │  locked lanes   bound_op arrays    KAT gate       engine manifest    │ │
  │  └───────────────────────────────────────────────────────────────────────┘ │
  └───────────┬─────────────────────────────────────────────────────────────────┘
              │ gc ABI 2 (dlopen, hash-pinned, contract-locked)
              ▼
  ┌─────────────────────────────────────────────────────────────────────────────┐
  │  libgenring_cipher.so   (gcgen output; PRNG, lanes, socket ext)            │
  └─────────────────────────────────────────────────────────────────────────────┘

                                    FACTORY (build time)
  ┌─────────────────────────────────────────────────────────────────────────────┐
  │  gen_srsp.py                                                                │
  │   loader.py ──► planner.py ──► contract.py ──► render.py ──► factory.py     │
  │       │             │              │              │              │          │
  │   genring/v1    ring.lock.json  abi.contract   templates/*.tmpl  gcgen +    │
  │   3-tier        data_links.json  (hash lock)   (this listing)   gcpack     │
  └─────────────────────────────────────────────────────────────────────────────┘

                                    ADAPTORS / PROFILES
  ┌─────────────────────────────────────────────────────────────────────────────┐
  │  ring-mapdb ──► GenContainer ──► gen_desktop specific browsers             │
  │  ring-router (relay)   ring-mobile (privatized)   ring-boot (attestation)  │
  │  gen_kernel image stage: boot artifacts + boot-mode data links             │
  └─────────────────────────────────────────────────────────────────────────────┘
```

## 2. File inventory (what gets generated)

### Python — `gen_srsp/` + entry point

| File | Responsibility |
|---|---|
| `gen_srsp.py` | CLI entry: `lint plan emit build pack engine verify-abi doctor` |
| `gen_srsp/errors.py` | Typed E-codes E1xx–E6xx, exit-code mapping |
| `gen_srsp/loader.py` | `genring/v1` load + three-tier validator |
| `gen_srsp/planner.py` | `ring.lock.json`, `components.json`, `data_links.json`, roster hash |
| `gen_srsp/contract.py` | ABI contract hash (kernel rev + tier surface + registry + template bytes) |
| `gen_srsp/render.py` | `{{TOKEN}}` template engine (substitution only, deterministic) |
| `gen_srsp/registry.py` | Op registry surface from gcgen vocabulary |
| `gen_srsp/factory.py` | gcgen/gcpack orchestration, loader pin patching |

### C++ templates — `templates/` (rendered into `build/gen/`)

| Template | Renders to | Contract role |
|---|---|---|
| `srsp_abi.hpp.tmpl` | `srsp_abi.hpp` | Contract header; inline-namespace link lock; locked structs |
| `srsp_frame.hpp.tmpl` | `srsp_frame.hpp` | SRC2 layout, lane enum, tag binding |
| `srsp_registry.cpp.tmpl` | `srsp_registry.cpp` | Generated op table (full or tailored) |
| `srsp_component.cpp.tmpl` | `srsp_component.cpp` | C ABI shim + dispatch table + contract exports |
| `srsp_engine.hpp.tmpl` | `srsp_engine.hpp` | Engine public surface |
| `srsp_engine.cpp.tmpl` | `srsp_engine.cpp` | Registry dispatch, pack interpreter, KAT gate |
| `ringd_main.cpp.tmpl` | `ringd_main.cpp` | Service skeleton: planes, socket, guards |
| `ringctl_main.cpp.tmpl` | `ringctl_main.cpp` | CLI skeleton |
| `profile_router.cpp.tmpl` | `ring_router_main.cpp` | Relay profile |
| `profile_mobile.cpp.tmpl` | `ring_mobile_main.cpp` | Privatized-node profile |
| `profile_boot.cpp.tmpl` | `ring_boot_main.cpp` | Attestation agent profile |

### C++ hand-written — `src/engine/` + `src/kernel/`

| File | Responsibility |
|---|---|
| `src/engine/engine_core.hpp/.cpp` | Engine runtime, sliding window, hot swap |
| `src/engine/pipeline.hpp` | `pipeline<Lane>` template class |
| `src/engine/registry.hpp` | Op registry, `bound_op`, type-erased dispatch |
| `src/engine/pack.hpp/.cpp` | Engine pack parsing, KAT verification |
| `src/kernel/sha256.hpp` | Existing hash primitive ✅ |
| `src/kernel/key_rotation.*` | Existing epoch machinery ✅ |
| `src/kernel/ring_handshake.*` | Existing session handshake ✅ |
| `src/kernel/consensus.*`, `store.*`, `spinlock.*`, `audit_log.*`, `ring_state_machine.*` | Existing kernel ✅ |

---

## 3. Documented C++ designs — full class listings

### 3.1 Contract & frame layer

```cpp
// srsp_abi.hpp — GENERATED from srsp_abi.hpp.tmpl
// Contract header. Every interface lives in the contract-named inline
// namespace so the MANGLED SYMBOL differs per contract: a kernel object
// built from plan A cannot link a service object built from plan B.

namespace srsp {
inline namespace abi_{{CONTRACT8}} {          // ← link-time lock

/// Contract constants baked at emit time.
constexpr char     kContract[]    = "{{CONTRACT64}}";   ///< 64-hex contract hash
constexpr uint32_t kKernelAbi     = {{KERNEL_ABI}};     ///< bumped only on kernel change
constexpr uint32_t kFrameOverhead = 43;                  ///< SRC2: 11 header + 32 tag
constexpr uint8_t  kLaneControl   = 0;                   ///< control lane id
constexpr uint8_t  kLaneBulk      = 1;                   ///< bulk lane id

/// Exact wire-layout frame header (locked by static_assert).
struct frame_header {
    char     magic[4];     ///< "SRC2"
    uint32_t plain_len;    ///< plaintext length, little-endian
    uint16_t chunk;        ///< chunk size used for padding
    uint8_t  lane;         ///< lane id, authenticated
};
static_assert(sizeof(frame_header) == 11);
static_assert(offsetof(frame_header, lane) == 10);

/// Epoch acceptance window shared with key_rotation.
struct epoch_window {
    uint64_t current;      ///< current epoch number
    uint8_t  overlap;      ///< how many past epochs remain acceptable
};
static_assert(sizeof(epoch_window) == 16);

// Tier-2/3 rendered structs (one per active feature):
//   struct database_policy { name, type, replication, lane };
//   struct attestation_policy { mode, realtime_ms, on_reject, sync_budget_s };
//   struct interleave_policy { enabled, targets, window_mb };
//   struct subscription_policy { provider, upkeep_ttl_s };
{{LOCKED_STRUCTS}}
}  // inline namespace

// dlopen boundary probe — visible even across the inline namespace.
extern "C" const char* srsp_component_contract();   ///< returns kContract
extern "C" uint32_t    srsp_component_kernel_abi(); ///< returns kKernelAbi
}  // namespace srsp
```

```cpp
// srsp_frame.hpp — GENERATED from srsp_frame.hpp.tmpl
namespace srsp::frame {

/// Lane selection for seal/open; bound into the header and tag.
enum class lane : uint8_t { control = 0, bulk = 1 };

/// Seal a frame. Lane is an authenticated header byte.
bytes seal(const bytes& key, const bytes& plaintext, const bytes& aad,
           const config& cfg, lane l);

/// Open a frame; verifies magic, lane byte, length, tag.
bool open(const bytes& key, const bytes& sealed, const bytes& aad,
          bytes& out, const config& cfg, lane l);

constexpr size_t overhead() { return 43; }   ///< 11 header + 32 tag
}  // namespace srsp::frame
```

### 3.2 Engine — pipeline and registry (template classes)

```cpp
// src/engine/pipeline.hpp — hand-written
// pipeline<Lane>: an ordered, immutable sequence of bound ops for one lane.
// Compile-time lane tag enables the locked fast path (zero dispatch).

namespace srsp::engine {

template<lane Lane>
class pipeline {
public:
    // ---- construction ----
    pipeline() = default;
    explicit pipeline(std::vector<bound_op> ops);      ///< from interpreter
    static pipeline locked(const bytes& seed);         ///< compile-time lane

    // ---- crypto surface ----
    bytes seal(std::span<const std::byte> pt, uint64_t epoch) const;
    bytes open(std::span<const std::byte> ct, uint64_t epoch) const;

    // ---- introspection ----
    size_t   op_count() const;
    uint64_t contract8() const;
    uint64_t epoch_binding() const;
    bool     compatible_with(const pipeline& other) const;

private:
    std::vector<bound_op> ops_;       ///< immutable after construction
    uint64_t contract8_;              ///< must match engine contract
    uint64_t epoch_binding_;          ///< epoch this pipeline was bound to
};

// Explicit instantiations for the two locked lanes.
extern template class pipeline<lane::control>;
extern template class pipeline<lane::bulk>;

}  // namespace srsp::engine
```

```cpp
// src/engine/registry.hpp — hand-written
// Op registry: compile-time table of every operation the component supports.
// The interpreter binds a pack's op names to these slots at load time.

namespace srsp::engine {

/// One registry slot. fwd/rev are the operation's forward and inverse.
struct op_entry {
    const char* name;                      ///< op name as used in packs
    op_kind     kind;                      ///< perm | growth | terminal | mixer
    op_fn       fwd;                       ///< forward transform
    op_fn       rev;                       ///< inverse (nullptr for terminals)
};

/// A bound op: registry slot + decoded parameters. Immutable once bound.
struct bound_op {
    const op_entry* op;                    ///< registry slot
    op_params       params;                ///< decoded at load, never at seal time
};

/// Registry: static lookup by name; tailored subset at compile time.
class registry {
public:
    static const op_entry* find(std::string_view name);
    static size_t          size();
    static const op_entry* at(size_t i);
    static bool            contains(std::string_view name);

private:
    static constexpr op_entry table[] = {{REGISTRY_ROWS}};  ///< generated
};

/// Container object: bit-width data container with window locks.
/// Fast, memory-hungry; windows bound parallel operation.
class container_object {
public:
    explicit container_object(size_t width_bits, size_t window_mb);

    void   pack(std::span<const std::byte> src);        ///< bit-pack into container
    bytes  unpack() const;                               ///< extract packed bits
    size_t window_count() const;                         ///< number of lockable windows
    bool   lock_window(size_t idx);                      ///< acquire a window lock
    void   unlock_window(size_t idx);                    ///< release a window lock

private:
    size_t width_bits_;
    size_t window_mb_;
    std::vector<std::byte> bits_;
    std::vector<std::mutex> windows_;
};

}  // namespace srsp::engine
```

```cpp
// src/engine/pack.hpp — hand-written
// Engine pack: a sealed .gcdef.enc that reconfigures the engine at runtime.

namespace srsp::engine {

/// Parsed engine pack manifest (after unseal + schema check).
struct pack_manifest {
    std::string schema;                    ///< "srsp-engine/1"
    uint64_t    contract8;                 ///< must match engine contract
    uint64_t    epoch_binding;             ///< epoch this pack binds to
    std::vector<std::string> required_ops; ///< ops the engine must have
    std::map<std::string, pipeline_spec> pipelines;  ///< lane -> ops
    std::vector<kat_vector> kat;           ///< known-answer vectors
    std::vector<bytes> signatures;         ///< quorum + provider signatures
};

/// KAT vector: one known-answer test for a named pipeline.
struct kat_vector {
    std::string pipeline;                  ///< which pipeline this tests
    bytes       pt;                        ///< known plaintext
    bytes       ct;                        ///< known ciphertext
    bytes       tag;                       ///< known tag
};

/// Parse and validate a sealed engine pack.
/// All gates run BEFORE any plaintext touches the new pipeline:
///   1. verify quorum + provider signatures
///   2. verify sha256 vs consensus-committed proposal
///   3. unseal (bootstrap creds)
///   4. schema + contract8 + required_ops check
///   5. interpret ops into bound_op arrays
///   6. run KAT vectors — any failure refuses the pack
///   7. publish
class pack_reader {
public:
    static std::optional<pack_manifest> from_sealed(
        std::span<const std::byte> sealed, const creds& c);

private:
    static bool verify_signatures(const pack_manifest& m);
    static bool verify_contract(const pack_manifest& m);
    static bool verify_kat(const pack_manifest& m, const registry& r);
};

}  // namespace srsp::engine
```

```cpp
// src/engine/engine_core.hpp — hand-written
// engine: owns the sliding window of pipelines and performs atomic hot swap.

namespace srsp::engine {

class engine {
public:
    explicit engine(std::shared_ptr<pipeline<lane::bulk>> bulk,
                    std::shared_ptr<pipeline<lane::control>> control);

    // ---- sealing / opening ----
    bytes seal(std::span<const std::byte> pt, lane l, uint64_t epoch) const;
    bytes open(std::span<const std::byte> ct, lane l, uint64_t epoch) const;

    // ---- hot swap ----
    /// Atomically publish a new pipeline. In-flight operations finish on the
    /// old shared_ptr; the sliding window drains it.
    void swap(std::shared_ptr<pipeline<lane::bulk>> next_bulk,
              std::shared_ptr<pipeline<lane::control>> next_control);

    // ---- introspection ----
    uint64_t current_epoch() const;
    uint64_t contract8() const;
    bool     accepts_epoch(uint64_t e) const;   ///< sliding-window check

private:
    std::atomic<std::shared_ptr<pipeline<lane::bulk>>>    bulk_;
    std::atomic<std::shared_ptr<pipeline<lane::control>>> control_;
    uint64_t epoch_;
    uint64_t contract8_;
    uint8_t  overlap_;
};

}  // namespace srsp::engine
```

### 3.3 Service layer (ringd)

```cpp
// src/kernel/ringd.hpp — hand-written
// ringd: the service daemon. Owns all planes and the engine.

namespace srsp {

/// Service daemon. One instance per machine.
class ringd {
public:
    ringd(const config& cfg, std::shared_ptr<engine::engine> eng);

    // ---- lifecycle ----
    bool start();                          ///< bind socket, start listener
    void stop();                           ///< graceful shutdown
    bool is_running() const;

    // ---- membership ----
    bool join(const invite_token& tok);    ///< join via consensus proposal
    bool leave();                          ///< drain + leave
    std::vector<node_info> roster() const;

    // ---- data plane ----
    bool put(const bytes& key, const bytes& val, lane l);
    std::optional<bytes> get(const bytes& key, lane l) const;
    bool vault_put(const std::filesystem::path& src, const std::string& name);
    std::optional<bytes> vault_read(const std::string& name,
                                    size_t offset, size_t length) const;

    // ---- attestation ----
    attestation_verdict attest() const;    ///< build quote, ask anchor
    bool realtime_reauth();                ///< periodic re-auth heartbeat

    // ---- recalibration ----
    bool recalibrate(uint64_t new_epoch, const bytes& pack_sha256);

private:
    config cfg_;
    std::shared_ptr<engine::engine> eng_;
    std::shared_ptr<kernel::consensus> consensus_;
    std::shared_ptr<kernel::key_rotation> rotation_;
    std::shared_ptr<kernel::store> store_;
    std::shared_ptr<kernel::audit_log> audit_;
    std::shared_ptr<kernel::state_machine> fsm_;
    std::unique_ptr<socket_listener> listener_;
};

}  // namespace srsp
```

### 3.4 Adaptor layer (mapdb, router, boot)

```cpp
// src/adaptor/mapdb_adaptor.hpp — hand-written
// Adaptor: expose ring databases as mapdb tables for gen_data_component.

namespace srsp::adaptor {

/// mapdb adaptor: bridges ring databases into GenContainer mapdb tables.
class mapdb_adaptor {
public:
    explicit mapdb_adaptor(const std::string& control_socket);

    bool connect();                        ///< connect to ringd control socket
    void disconnect();

    // ---- table surface ----
    std::vector<std::string> tables() const;
    std::optional<bytes> get(const std::string& table,
                             const bytes& key) const;
    bool put(const std::string& table, const bytes& key, const bytes& val);
    std::vector<bytes> scan(const std::string& table,
                            const bytes& prefix, size_t limit) const;

    // ---- watch ----
    uint64_t watch(const std::string& table, const bytes& key,
                   std::function<void(const bytes&)> cb);
    void unwatch(uint64_t handle);

private:
    std::string socket_path_;
    int fd_;
    std::map<uint64_t, std::function<void(const bytes&)>> watchers_;
};

}  // namespace srsp::adaptor
```

```cpp
// src/adaptor/router_relay.hpp — hand-written
// Relay: store-and-forward for sealed containers; holds no plaintext.

namespace srsp::adaptor {

/// Router relay: forwards sealed fragments between nodes.
/// Holds no plaintext, no keys beyond transport.
class router_relay {
public:
    explicit router_relay(const std::vector<std::string>& upstreams);

    bool start();
    bool relay(const bytes& sealed_fragment);   ///< forward to next hop
    size_t queue_depth() const;

private:
    std::vector<std::string> upstreams_;
    std::deque<bytes> queue_;
};

}  // namespace srsp::adaptor
```

```cpp
// src/adaptor/boot_agent.hpp — hand-written
// Boot agent: attestation before rootfs unlock.

namespace srsp::adaptor {

/// Boot agent: runs inside gen_kernel initramfs, before rootfs unlock.
class boot_agent {
public:
    explicit boot_agent(const attestation_policy& pol);

    /// Full boot flow: HELLO -> CHALLENGE -> QUOTE -> VERDICT.
    boot_result boot();

private:
    attestation_policy pol_;
    bytes device_key_;
    bytes measured_boot_;
    uint64_t epoch_;

    bytes build_quote(const bytes& nonce) const;
    boot_result on_accept(const verdict& v);
    boot_result on_reject(const verdict& v);
    boot_result on_partition();
};

/// Boot outcome.
enum class boot_result { booted, locked, wiped, repurposed, reauth, refused };

}  // namespace srsp::adaptor
```

### 3.5 Transport & handshake adaptors

```cpp
// src/kernel/transport.hpp — hand-written
// Transport abstraction: TCP for reliable, UDP for gossip.

namespace srsp::transport {

/// Transport interface; injected into the kernel.
class transport {
public:
    virtual ~transport() = default;
    virtual bool send(const bytes& frame, const endpoint& to) = 0;
    virtual std::optional<bytes> recv(std::chrono::milliseconds timeout) = 0;
    virtual void set_handler(std::function<void(bytes)> on_frame) = 0;
};

/// TCP transport: handshake, consensus, chunk transfer.
class tcp_transport : public transport {
public:
    explicit tcp_transport(uint16_t port);
    bool send(const bytes& frame, const endpoint& to) override;
    std::optional<bytes> recv(std::chrono::milliseconds timeout) override;
    void set_handler(std::function<void(bytes)> on_frame) override;
private:
    int listen_fd_;
    std::map<endpoint, int> peers_;
};

/// UDP transport: gossip discovery, heartbeats, lease notices.
class udp_transport : public transport {
public:
    explicit udp_transport(uint16_t port);
    bool send(const bytes& frame, const endpoint& to) override;
    std::optional<bytes> recv(std::chrono::milliseconds timeout) override;
    void set_handler(std::function<void(bytes)> on_frame) override;
private:
    int fd_;
};

}  // namespace srsp::transport
```

---

## 4. C++ template file listing

```
templates/
├── srsp_abi.hpp.tmpl              # contract header + inline-namespace link lock
│     tokens: {{CONTRACT8}} {{CONTRACT64}} {{KERNEL_ABI}} {{LOCKED_STRUCTS}}
│
├── srsp_frame.hpp.tmpl            # SRC2 layout + lane enum + seal/open
│     tokens: {{LANE_ENUM}} {{SEAL_IMPL}} {{OPEN_IMPL}}
│
├── srsp_registry.cpp.tmpl         # generated op table (full or tailored)
│     tokens: {{REGISTRY_ROWS}} {{REGISTRY_SIZE}}
│
├── srsp_component.cpp.tmpl        # C ABI shim + dispatch + contract exports
│     tokens: {{DISPATCH_ROWS}} {{CONTRACT64}} {{KERNEL_ABI}}
│
├── srsp_engine.hpp.tmpl           # engine public surface
│     tokens: {{ENGINE_CLASS}} {{PIPELINE_CLASS}} {{REGISTRY_CLASS}}
│
├── srsp_engine.cpp.tmpl           # registry dispatch + pack interpreter + KAT
│     tokens: {{INTERPRETER_BODY}} {{KAT_GATE}} {{SWAP_IMPL}}
│
├── ringd_main.cpp.tmpl            # service skeleton: planes, socket, guards
│     tokens: {{PLANES_INIT}} {{SOCKET_SETUP}} {{GUARD_WIRING}} {{LOOP_BODY}}
│
├── ringctl_main.cpp.tmpl          # CLI skeleton
│     tokens: {{COMMAND_TABLE}} {{USAGE_TEXT}}
│
├── profile_router.cpp.tmpl        # relay profile (store-and-forward only)
│     tokens: {{UPSTREAM_LIST}} {{RELAY_LOOP}}
│
├── profile_mobile.cpp.tmpl        # privatized-node profile
│     tokens: {{PRIVATE_NS}} {{SELECTIVE_SYNC}}
│
└── profile_boot.cpp.tmpl          # attestation agent profile
      tokens: {{ATTESTATION_POLICY}} {{QUOTE_BUILD}} {{VERDICT_HANDLE}}
```

Every template renders deterministically from `(ring.yaml, contract hash)`; the renderer performs only `{{TOKEN}}` substitution, with repetition assembled in Python and injected as single tokens. This keeps templates auditable as plain C++ and makes the linkage lock trustworthy.

---

**Continue?** → next step is either:
1. Start emitting the actual files (`gen_srsp/errors.py` → `loader.py` → `planner.py` → templates), or
2. Expand any section above (e.g., full `srsp_engine.cpp.tmpl` body, or the `ringd_main.cpp.tmpl` loop).
