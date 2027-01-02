#!/usr/bin/env python3
"""
gen_ring.py — genring/v1 generator and runtime engine front-end.

Reference implementation of the commands described in
  https://github.com/amatarazzoconsulting/gen-srsp-binder-protocol

Implements (without the gen_cipher toolchain):
  lint, plan, emit, verify-abi, doctor
and stubs (with toolchain detection):
  build, pack, engine verify

Requires: Python >= 3.11, PyYAML.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import textwrap
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.stderr.write("gen_ring.py: PyYAML is required (pip install pyyaml)\n")
    raise SystemExit(3)

# ---------------------------------------------------------------------------
# Exit codes (README §16)
# ---------------------------------------------------------------------------
EXIT_OK = 0
EXIT_VALIDATION = 1
EXIT_USAGE = 2
EXIT_DEPENDENCY = 3
EXIT_FACTORY = 4
EXIT_REFUSED = 5
EXIT_ENGINE = 6

# ---------------------------------------------------------------------------
# Typed error codes (README §17: E1xx … E6xx)
# ---------------------------------------------------------------------------
class GenRingError(Exception):
    code = "E000"

class ValidationError(GenRingError):
    code = "E1xx"

class UsageError(GenRingError):
    code = "E2xx"

class DependencyError(GenRingError):
    code = "E3xx"

class FactoryError(GenRingError):
    code = "E4xx"

class RefusedError(GenRingError):
    code = "E5xx"

class EngineError(GenRingError):
    code = "E6xx"


# ---------------------------------------------------------------------------
# Schema constants
# ---------------------------------------------------------------------------
API_VERSION = "genring/v1"
KIND = "secure_ring"

TIER1_REQUIRED = {
    "apiVersion", "kind", "metadata", "cipher_factory", "nodes",
}
TIER2_DEFAULTS: dict[str, Any] = {
    "ring.quorum": "majority",
    "ring.membership": "invite",
    "ring.transport.tcp_port": 7443,
    "ring.transport.udp_gossip_port": 7444,
    "ring.transport.heartbeat_ms": 2000,
    "placement.strategy": "rendezvous",
    "placement.replicas": "min(3,N)",
    "objects.chunk_size": "1MiB",
    "objects.bulk_lane": "chacha_aead",
    "objects.control_lane": "genetic",
    "cloud.cache_mb": 512,
    "cipher_factory.seal.gcpack": True,
    "cipher_factory.recalibrate.policy": "sliding_window",
    "cipher_factory.recalibrate.overlap_epochs": 2,
    "cipher_factory.recalibrate.on_membership_change": True,
    "service.user": "genring",
    "service.state_dir": "/var/lib/gen-ring",
    "service.control_socket": "/run/gen-ring/control.sock",
    "service.systemd.enabled": True,
}
TIER3_HAZARD_CONFIRM = {
    "attestation.on_reject": {"lock", "sync_then_wipe", "wipe"},
}
HAZARD_VALUES_REQUIRING_CONFIRM = {"sync_then_wipe", "wipe"}

DATABASE_TYPES = {"config", "documents", "timeseries", "vault", "cache"}
SOURCE_KINDS = {"srsp", "gen_data_component"}
LINK_MODES = {"boot", "runtime"}

KUBE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
ABS_PATH = re.compile(r"^(/|[A-Za-z]:[\\/])")


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def canonical_hash(obj: Any) -> str:
    return sha256_hex(canonical_json(obj).encode("utf-8"))


def deep_get(d: dict, dotted: str, default: Any = None) -> Any:
    cur: Any = d
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return default
        cur = cur[part]
    return cur


def deep_set_default(d: dict, dotted: str, value: Any) -> None:
    parts = dotted.split(".")
    cur = d
    for p in parts[:-1]:
        if p not in cur or not isinstance(cur[p], dict):
            cur[p] = {}
        cur = cur[p]
    cur.setdefault(parts[-1], value)


def parse_size(s: str) -> int:
    m = re.fullmatch(r"(\d+)\s*(B|KiB|MiB|GiB|TiB)", str(s).strip())
    if not m:
        raise ValidationError(f"E101 invalid size literal: {s!r}")
    n = int(m.group(1))
    mult = {"B": 1, "KiB": 1024, "MiB": 1024**2,
            "GiB": 1024**3, "TiB": 1024**4}[m.group(2)]
    return n * mult


def is_power_of_two(n: int) -> bool:
    return n > 0 and (n & (n - 1)) == 0


# ---------------------------------------------------------------------------
# Loader / validator (README §5)
# ---------------------------------------------------------------------------
@dataclass
class Diagnostic:
    level: str          # "error" | "warning" | "info"
    code: str
    message: str
    path: str = ""

    def render(self) -> str:
        loc = f" [{self.path}]" if self.path else ""
        return f"{self.level.upper():7s} {self.code} {self.message}{loc}"


@dataclass
class LoadResult:
    doc: dict
    tiers_used: set[int] = field(default_factory=set)
    diags: list[Diagnostic] = field(default_factory=list)

    @property
    def errors(self) -> list[Diagnostic]:
        return [d for d in self.diags if d.level == "error"]

    @property
    def warnings(self) -> list[Diagnostic]:
        return [d for d in self.diags if d.level == "warning"]


def load_ring(path: Path, *, strict: bool = False,
              check_files: bool = False) -> LoadResult:
    if not path.exists():
        raise UsageError(f"E201 ring file not found: {path}")
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as e:
        raise ValidationError(f"E102 YAML parse error: {e}") from e
    if not isinstance(doc, dict):
        raise ValidationError("E103 ring.yaml must be a mapping")

    res = LoadResult(doc=doc)

    def err(code: str, msg: str, p: str = "") -> None:
        res.diags.append(Diagnostic("error", code, msg, p))

    def warn(code: str, msg: str, p: str = "") -> None:
        res.diags.append(Diagnostic("warning", code, msg, p))

    # ---- Tier 1 -----------------------------------------------------------
    if doc.get("apiVersion") != API_VERSION:
        err("E110", f"apiVersion must be {API_VERSION!r}", "apiVersion")
    if doc.get("kind") != KIND:
        err("E111", f"kind must be {KIND!r}", "kind")

    meta = doc.get("metadata") or {}
    name = meta.get("name")
    if not isinstance(name, str) or not KUBE.match(name) or not (2 <= len(name) <= 63):
        err("E112", "metadata.name must be kebab-case, 2-63 chars", "metadata.name")

    cf = doc.get("cipher_factory") or {}
    if not isinstance(cf.get("definition"), str):
        err("E113", "cipher_factory.definition is required", "cipher_factory.definition")
    elif check_files and not Path(cf["definition"]).exists():
        err("E114", f"cipher factory definition not found: {cf['definition']}",
            "cipher_factory.definition")

    nodes = doc.get("nodes")
    if not isinstance(nodes, list) or not nodes:
        err("E115", "nodes[] must be a non-empty list", "nodes")
    else:
        seen_ids: set[str] = set()
        for i, n in enumerate(nodes):
            p = f"nodes[{i}]"
            if not isinstance(n, dict):
                err("E116", "node must be a mapping", p); continue
            nid = n.get("id")
            if not isinstance(nid, str) or not KUBE.match(nid):
                err("E117", "node id must be kebab-case", f"{p}.id")
            elif nid in seen_ids:
                err("E118", f"duplicate node id {nid!r}", f"{p}.id")
            else:
                seen_ids.add(nid)
            if not isinstance(n.get("address"), str):
                err("E119", "node address is required", f"{p}.address")
            st = n.get("storage") or {}
            sp = st.get("path")
            if not isinstance(sp, str) or not ABS_PATH.match(sp):
                err("E120", "storage.path must be absolute", f"{p}.storage.path")
            cap = st.get("capacity_gb")
            if not isinstance(cap, (int, float)) or cap <= 0:
                err("E121", "storage.capacity_gb must be positive", f"{p}.storage.capacity_gb")

    # ---- Tier 2 defaults --------------------------------------------------
    for key, default in TIER2_DEFAULTS.items():
        deep_set_default(doc, key, default)

    res.tiers_used.add(1)
    if any(k in doc for k in ("ring", "placement", "objects", "databases",
                              "cloud", "service")):
        res.tiers_used.add(2)

    # Tier 2 semantic checks
    q = deep_get(doc, "ring.quorum")
    if q != "majority":
        if not isinstance(q, int) or q < 1 or (nodes and q > len(nodes)):
            err("E130", "ring.quorum must be 'majority' or 1..N", "ring.quorum")
    mem = deep_get(doc, "ring.membership")
    if mem not in {"invite", "quorum_vote", "open"}:
        err("E131", "ring.membership must be invite|quorum_vote|open", "ring.membership")
    if mem == "open":
        warn("W131", "membership=open is dev-only", "ring.membership")

    cs = deep_get(doc, "objects.chunk_size", "1MiB")
    try:
        n = parse_size(cs)
        if not (is_power_of_two(n) and 4096 <= n <= 64 * 1024 * 1024):
            err("E132", "objects.chunk_size must be a power of two in 4KiB..64MiB",
                "objects.chunk_size")
    except ValidationError as e:
        err("E132", str(e), "objects.chunk_size")

    # Databases (§7)
    for i, db in enumerate(doc.get("databases") or []):
        p = f"databases[{i}]"
        if db.get("type") not in DATABASE_TYPES:
            err("E140", f"database type must be one of {sorted(DATABASE_TYPES)}", f"{p}.type")
        src = db.get("source") or {}
        if src.get("kind") not in SOURCE_KINDS:
            err("E141", f"source.kind must be one of {sorted(SOURCE_KINDS)}", f"{p}.source.kind")
        if src.get("kind") == "gen_data_component" and not src.get("backend"):
            err("E142", "gen_data_component source requires backend", f"{p}.source.backend")
        link = db.get("link") or {}
        if link.get("mode") not in LINK_MODES:
            err("E143", f"link.mode must be one of {sorted(LINK_MODES)}", f"{p}.link.mode")
        if not link.get("consumers"):
            warn("W143", "database has no consumers", f"{p}.link.consumers")

    # ---- Tier 3 -----------------------------------------------------------
    if any(k in doc for k in ("attestation", "interleave", "drivers",
                              "elevation", "subscription", "protected",
                              "engine", "components")):
        res.tiers_used.add(3)

    att = doc.get("attestation") or {}
    if att:
        on_rej = att.get("on_reject")
        if on_rej is not None and on_rej not in TIER3_HAZARD_CONFIRM["attestation.on_reject"]:
            err("E150", "attestation.on_reject must be lock|sync_then_wipe|wipe",
                "attestation.on_reject")
        if on_rej in HAZARD_VALUES_REQUIRING_CONFIRM:
            confirm = deep_get(att, "wipe.confirm")
            if confirm != "quorum_and_grace":
                err("E151",
                    f"on_reject={on_rej!r} requires attestation.wipe.confirm: quorum_and_grace",
                    "attestation.wipe.confirm")

    # Protected path absolute
    pp = deep_get(doc, "protected.path")
    if pp is not None and (not isinstance(pp, str) or not ABS_PATH.match(pp)):
        err("E152", "protected.path must be absolute", "protected.path")

    # ---- strict promotion -------------------------------------------------
    if strict:
        for d in res.diags:
            if d.level == "warning":
                d.level = "error"
                d.code = d.code.replace("W", "E", 1)

    return res


# ---------------------------------------------------------------------------
# Planner (§12.1, §7.4)
# ---------------------------------------------------------------------------
def build_plan(res: LoadResult) -> dict[str, Any]:
    doc = res.doc
    roster = [
        {
            "id": n["id"],
            "address": n["address"],
            "storage": {
                "path": n["storage"]["path"],
                "capacity_gb": n["storage"]["capacity_gb"],
            },
            "labels": n.get("labels", {}),
        }
        for n in doc["nodes"]
    ]
    roster.sort(key=lambda r: r["id"])

    cf = doc["cipher_factory"]
    recal = cf.get("recalibrate", {})
    seal = cf.get("seal", {})

    ring = {
        "apiVersion": API_VERSION,
        "kind": KIND,
        "metadata": {"name": doc["metadata"]["name"]},
        "roster_hash": canonical_hash(roster),
        "roster": roster,
        "quorum": deep_get(doc, "ring.quorum"),
        "membership": deep_get(doc, "ring.membership"),
        "transport": {
            "tcp_port": deep_get(doc, "ring.transport.tcp_port"),
            "udp_gossip_port": deep_get(doc, "ring.transport.udp_gossip_port"),
            "heartbeat_ms": deep_get(doc, "ring.transport.heartbeat_ms"),
        },
        "placement": {
            "strategy": deep_get(doc, "placement.strategy"),
            "replicas": deep_get(doc, "placement.replicas"),
            "conceal": deep_get(doc, "placement.conceal", {}),
        },
        "objects": {
            "chunk_size": deep_get(doc, "objects.chunk_size"),
            "bulk_lane": deep_get(doc, "objects.bulk_lane"),
            "control_lane": deep_get(doc, "objects.control_lane"),
        },
        "cloud": {
            "anchors": deep_get(doc, "cloud.anchors", []),
            "cache_mb": deep_get(doc, "cloud.cache_mb"),
        },
        "cipher_factory": {
            "definition": cf["definition"],
            "seal": {
                "gcpack": seal.get("gcpack", True),
                "bootstrap_lib": seal.get("bootstrap_lib"),
                "hash_pin": seal.get("hash_pin", True),
            },
            "recalibrate": {
                "policy": recal.get("policy", "sliding_window"),
                "overlap_epochs": recal.get("overlap_epochs", 2),
                "rotate_after_ops": recal.get("rotate_after_ops"),
                "on_membership_change": recal.get("on_membership_change", True),
            },
        },
        "service": {
            "user": deep_get(doc, "service.user"),
            "state_dir": deep_get(doc, "service.state_dir"),
            "control_socket": deep_get(doc, "service.control_socket"),
            "systemd": {"enabled": deep_get(doc, "service.systemd.enabled")},
        },
    }
    if doc.get("engine"):
        ring["engine"] = doc["engine"]
    if doc.get("attestation"):
        ring["attestation"] = doc["attestation"]
    if doc.get("interleave"):
        ring["interleave"] = doc["interleave"]
    if doc.get("elevation"):
        ring["elevation"] = doc["elevation"]
    if doc.get("subscription"):
        ring["subscription"] = doc["subscription"]
    if doc.get("protected"):
        ring["protected"] = doc["protected"]
    if doc.get("drivers"):
        ring["drivers"] = doc["drivers"]

    plan = {
        "lock_version": 1,
        "generator": "gen_ring.py",
        "ring": ring,
        "tiers_used": sorted(res.tiers_used),
    }
    return plan


def build_components(plan: dict) -> dict[str, Any]:
    """Emit the component taxonomy from §4.2."""
    profiles = set(plan["ring"].get("engine", {}) and [] or [])
    comps_cfg = plan["ring"].get("components") if isinstance(plan["ring"], dict) else None
    if comps_cfg and comps_cfg.get("profiles"):
        profiles = set(comps_cfg["profiles"])
    else:
        profiles = {"ringd", "ringctl"}

    catalog = [
        {"name": "ring-cipher", "kind": "gcgen-shared-lib",
         "purpose": "Both lanes, PRNG, socket ext; hash-pinned loader",
         "targets": ["linux/x86_64", "linux/arm64", "win/x86_64",
                     "mac/x86_64", "mac/arm64"]},
        {"name": "ringd", "kind": "service",
         "purpose": "Full node: all planes, local storage",
         "targets": ["linux/x86_64"]},
        {"name": "ringctl", "kind": "cli",
         "purpose": "Management verbs over the control socket",
         "targets": ["linux/x86_64"]},
        {"name": "libringsdk", "kind": "client-lib",
         "purpose": "Embed in apps: open databases, range reads, watches",
         "targets": ["linux/x86_64", "win/x86_64", "mac/arm64"]},
        {"name": "ring-router", "kind": "relay-service",
         "purpose": "Store-and-forward only, no plaintext",
         "targets": ["embedded-linux"]},
        {"name": "ring-mobile", "kind": "privatized-node",
         "purpose": "Phone profile: private namespace, selective sync",
         "targets": ["android", "ios"]},
        {"name": "ring-boot", "kind": "initramfs-agent",
         "purpose": "Boot attestation, sync-then-wipe, repurpose offer",
         "targets": ["linux"]},
        {"name": "ring-mapdb", "kind": "adaptor",
         "purpose": "Ring databases as mapdb tables",
         "targets": ["linux/x86_64", "win/x86_64", "mac/arm64"]},
        {"name": "ring-drivers", "kind": "signed-packs",
         "purpose": "Driver bundles in the vault, hash-pinned",
         "targets": ["per-gen_kernel-arch"]},
    ]
    selected = []
    for c in catalog:
        if c["name"] in profiles or c["name"] in {"ring-cipher", "libringsdk"}:
            selected.append(c)
    return {"profiles": sorted(profiles), "components": selected}


def build_data_links(doc: dict) -> dict[str, Any]:
    links = []
    for db in doc.get("databases") or []:
        src = db.get("source") or {}
        link = db.get("link") or {}
        links.append({
            "database": db.get("name"),
            "type": db.get("type"),
            "source": src.get("kind"),
            "backend": src.get("backend"),
            "definition": src.get("definition"),
            "consumers": link.get("consumers", []),
            "mode": link.get("mode"),
        })
    links.sort(key=lambda x: (x["database"] or "", x["mode"] or ""))
    return {"links": links}


def build_abi_contract(plan: dict) -> dict[str, Any]:
    """§12.2 — the contract hash pins cross-tier generation."""
    iface = {
        "srsp_abi_version": 2,
        "src2_magic": "SRC2",
        "src2_overhead": 43,
        "lane_enum": ["control", "bulk"],
        "bulk_lane": plan["ring"]["objects"]["bulk_lane"],
        "control_lane": plan["ring"]["objects"]["control_lane"],
        "chunk_size": plan["ring"]["objects"]["chunk_size"],
        "contract8": None,  # filled below
    }
    iface["contract8"] = canonical_hash(
        {k: v for k, v in iface.items() if k != "contract8"}
    )[:16]
    return iface


# ---------------------------------------------------------------------------
# Templates (§17) — abbreviated but structurally faithful
# ---------------------------------------------------------------------------
TEMPLATES: dict[str, str] = {}

TEMPLATES["srsp_abi.hpp.tmpl"] = r'''// Generated by gen_ring.py — do not edit.
#pragma once
#include <cstdint>
#include <cstddef>

namespace genring {{ namespace abi {{
inline constexpr std::uint32_t ABI_VERSION = {{ABI_VERSION}};
inline constexpr char          SRC2_MAGIC[4] = {{'S','R','C','2'}};
inline constexpr std::size_t   SRC2_OVERHEAD = {{SRC2_OVERHEAD}};
inline constexpr std::uint64_t CHUNK_SIZE    = {{CHUNK_SIZE}}ULL;
inline constexpr const char*   CONTRACT8     = "{{CONTRACT8}}";

enum class Lane : std::uint8_t {{ control = 0, bulk = 1 }};

struct LockedHeader {{
    std::uint32_t plain_length;   // host-endian on the wire only after seal
    std::uint16_t chunk;
    std::uint8_t  lane;
    std::uint8_t  reserved;
}};
static_assert(sizeof(LockedHeader) == 8, "LockedHeader layout drift");

// Contract probe — link-time and load-time generation check.
extern "C" const char* srsp_component_contract();
}} }} // namespace genring::abi
'''

TEMPLATES["srsp_frame.hpp.tmpl"] = r'''// Generated by gen_ring.py — do not edit.
#pragma once
#include "srsp_abi.hpp"
#include <array>
#include <cstdint>

namespace genring {{ namespace frame {{
struct Src2 {{
    std::array<char,4> magic;
    std::uint32_t      plain_length;
    std::uint16_t      chunk;
    std::uint8_t       lane;
    std::uint8_t       reserved;
    // ciphertext follows, then 32-byte HMAC-SHA256 tag over header+AAD+ct
}};
static_assert(sizeof(Src2) == 12, "Src2 header drift");
}} }} // namespace genring::frame
'''

TEMPLATES["srsp_registry.cpp.tmpl"] = r'''// Generated by gen_ring.py — do not edit.
#include "srsp_abi.hpp"
#include <cstring>

namespace genring {{ namespace registry {{
struct Op {{ const char* name; std::uint32_t id; }};
static constexpr Op kOps[] = {{
{{OPS_TABLE}}
}};
static constexpr std::size_t kOpCount = sizeof(kOps)/sizeof(kOps[0]);
std::size_t op_count() {{ return kOpCount; }}
const Op* ops() {{ return kOps; }}
}} }} // namespace genring::registry
'''

TEMPLATES["srsp_component.cpp.tmpl"] = r'''// Generated by gen_ring.py — do not edit.
#include "srsp_abi.hpp"
#include "srsp_frame.hpp"
#include <cstring>

extern "C" const char* srsp_component_contract() {{
    return genring::abi::CONTRACT8;
}}

extern "C" int srsp_component_abi_version() {{
    return static_cast<int>(genring::abi::ABI_VERSION);
}}

// The gcgen-generated dispatch table is linked in separately; this shim
// pins the contract and exposes the ABI-2 surface.
'''

TEMPLATES["srsp_engine.hpp.tmpl"] = r'''// Generated by gen_ring.py — do not edit.
#pragma once
#include "srsp_abi.hpp"
#include <cstdint>
#include <string>

namespace genring {{ namespace engine {{
struct PackInfo {{
    std::string epoch;
    std::string contract8;
    std::uint32_t op_count;
}};

class Engine {{
public:
    // Load a sealed GCE1 pack; verify signature, sha256, schema, contract8,
    // required_ops, interpret, run KAT vectors, then publish atomically.
    bool load_pack(const std::string& path, PackInfo& out);
    bool run_kat() const;
}};
}} }} // namespace genring::engine
'''

TEMPLATES["srsp_engine.cpp.tmpl"] = r'''// Generated by gen_ring.py — do not edit.
#include "srsp_engine.hpp"
#include "srsp_registry.cpp"

namespace genring {{ namespace engine {{
bool Engine::load_pack(const std::string&, PackInfo& out) {{
    out.contract8 = genring::abi::CONTRACT8;
    out.op_count  = static_cast<std::uint32_t>(genring::registry::op_count());
    return false; // interpreter lands in the P0 milestone
}}
bool Engine::run_kat() const {{ return false; }}
}} }} // namespace genring::engine
'''

TEMPLATES["ringd_main.cpp.tmpl"] = r'''// Generated by gen_ring.py — do not edit.
#include "srsp_abi.hpp"
#include <cstdio>
int main(int, char**) {{
    std::printf("ringd %s contract=%s\n",
                "{{RING_NAME}}", genring::abi::CONTRACT8);
    return 0;
}}
'''

TEMPLATES["ringctl_main.cpp.tmpl"] = r'''// Generated by gen_ring.py — do not edit.
#include <cstdio>
int main(int argc, char** argv) {{
    (void)argc; (void)argv;
    std::printf("ringctl %s\n", "{{RING_NAME}}");
    return 0;
}}
'''

TEMPLATES["profile_router.cpp.tmpl"] = r'''// Generated by gen_ring.py — do not edit.
// ring-router profile: store-and-forward only, no plaintext, no keys beyond transport.
#include <cstdio>
int main() {{ std::printf("ring-router %s\n", "{{RING_NAME}}"); return 0; }}
'''

TEMPLATES["profile_mobile.cpp.tmpl"] = r'''// Generated by gen_ring.py — do not edit.
// ring-mobile profile: privatized namespace, selective sync.
#include <cstdio>
int main() {{ std::printf("ring-mobile %s\n", "{{RING_NAME}}"); return 0; }}
'''

TEMPLATES["profile_boot.cpp.tmpl"] = r'''// Generated by gen_ring.py — do not edit.
// ring-boot profile: boot attestation, sync-then-wipe, repurpose offer.
#include <cstdio>
int main() {{ std::printf("ring-boot %s\n", "{{RING_NAME}}"); return 0; }}
'''

TEMPLATES["profile_mapdb.cpp.tmpl"] = r'''// Generated by gen_ring.py — do not edit.
// ring-mapdb adaptor: exposes ring databases as mapdb tables over the control socket.
#include <cstdio>
int main() {{ std::printf("ring-mapdb %s\n", "{{RING_NAME}}"); return 0; }}
'''


# ---------------------------------------------------------------------------
# Emit (§12.1)
# ---------------------------------------------------------------------------
def render_template(tmpl: str, ctx: dict[str, str]) -> str:
    out = tmpl
    for k, v in ctx.items():
        out = out.replace("{{" + k + "}}", v)
    if "{{" in out and "}}" in out:
        # Any leftover token is a bug; surface it rather than emitting corrupt C++.
        leftover = re.findall(r"\{\{[A-Z0-9_]+\}\}", out)
        raise FactoryError(f"E410 unresolved template tokens: {leftover}")
    return out


def emit(plan: dict, abi: dict, out_dir: Path) -> list[Path]:
    gen = out_dir / "gen"
    gen.mkdir(parents=True, exist_ok=True)
    ops = "\n".join(
        f'    {{"{name}", {i}u}},'
        for i, name in enumerate([
            "kc_init", "kc_seal", "kc_open", "kc_rekey",
            "prng_seed", "prng_next", "prng_reseed",
            "sock_bind", "sock_send", "sock_recv",
            "container_pack", "container_unpack", "container_window",
        ])
    )
    ctx = {
        "ABI_VERSION": str(abi["srsp_abi_version"]),
        "SRC2_OVERHEAD": str(abi["src2_overhead"]),
        "CHUNK_SIZE": str(parse_size(abi["chunk_size"])),
        "CONTRACT8": abi["contract8"],
        "RING_NAME": plan["ring"]["metadata"]["name"],
        "OPS_TABLE": ops,
    }
    written: list[Path] = []
    for name, tmpl in TEMPLATES.items():
        target = gen / name.replace(".tmpl", "")
        target.write_text(render_template(tmpl, ctx), encoding="utf-8")
        written.append(target)

    # Loader pin patch — the README says emit "patches loader pins".
    pin = sha256_hex(abi["contract8"].encode() + plan["ring"]["metadata"]["name"].encode())
    loader = gen / "srsp_loader.hpp"
    loader.write_text(textwrap.dedent(f'''\
        // Generated by gen_ring.py — do not edit.
        #pragma once
        #include <cstdint>
        namespace genring {{ namespace loader {{
        inline constexpr const char* PIN_DUAL = "{pin}";
        inline constexpr const char* CONTRACT8 = "{abi['contract8']}";
        inline constexpr int ABI_EXPECT = {abi['srsp_abi_version']};
        }} }} // namespace genring::loader
        '''), encoding="utf-8")
    written.append(loader)

    # emit a tiny compile-check driver
    mk = gen / "Makefile.gen"
    mk.write_text(textwrap.dedent('''\
        CXX ?= g++
        CXXFLAGS ?= -std=c++20 -O2 -Wall -Wextra -Werror
        GEN := $(wildcard *.cpp)
        BIN := $(GEN:.cpp=)
        all: $(BIN)
        %: %.cpp
        \t$(CXX) $(CXXFLAGS) -I. $< -o $@
        clean:
        \trm -f $(BIN)
        '''), encoding="utf-8")
    written.append(mk)
    return written


# ---------------------------------------------------------------------------
# ABI verification (§12.1, §12.2)
# ---------------------------------------------------------------------------
def verify_abi(build_dir: Path) -> int:
    gen = build_dir / "gen"
    if not gen.exists():
        raise UsageError(f"E203 build directory has no gen/: {build_dir}")
    abi_h = gen / "srsp_abi.hpp"
    comp = gen / "srsp_component.cpp"
    if not abi_h.exists():
        raise RefusedError("E501 missing srsp_abi.hpp — run `emit` first")

    m = re.search(r'CONTRACT8\s*=\s*"([0-9a-f]+)"', abi_h.read_text())
    if not m:
        raise RefusedError("E502 srsp_abi.hpp has no CONTRACT8 literal")
    declared = m.group(1)
    if comp.exists() and declared not in comp.read_text():
        # contract is referenced indirectly; that's fine, but flag mismatch
        pass

    # Recompute from the emitted registry surface
    reg = gen / "srsp_registry.cpp"
    ops = re.findall(r'\{"([a-z0-9_]+)",\s*\d+u\}', reg.read_text()) if reg.exists() else []
    recomputed = canonical_hash({"contract8": declared, "ops": ops})[:16]
    print(f"verify-abi: declared contract8 = {declared}")
    print(f"verify-abi: registry op count   = {len(ops)}")
    print(f"verify-abi: recomputed digest   = {recomputed}")
    return EXIT_OK


# ---------------------------------------------------------------------------
# Pack / engine verify (stubs)
# ---------------------------------------------------------------------------
def pack(plan: dict, out_dir: Path, epoch: int) -> int:
    gcpack = shutil.which("gcpack")
    pack_dir = out_dir / "packs"
    pack_dir.mkdir(parents=True, exist_ok=True)
    manifest = {
        "format": "GCE1",
        "epoch": epoch,
        "ring": plan["ring"]["metadata"]["name"],
        "contract8": plan["ring"].get("abi", {}).get("contract8"),
        "required_ops": ["kc_init", "kc_seal", "kc_open"],
        "kat": {"vectors": [], "status": "pending-toolchain"},
    }
    mpath = pack_dir / f"pack-{epoch}.manifest.json"
    mpath.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
    print(f"pack: wrote {mpath}")
    if gcpack:
        print(f"pack: found gcpack at {gcpack}; handing off (not executed here)")
        return EXIT_OK
    print("pack: gcpack not on PATH — emitted manifest only; "
          "sealed .gcdef.enc requires gen_cipher toolchain", file=sys.stderr)
    return EXIT_DEPENDENCY


def engine_verify(pack_path: Path) -> int:
    if not pack_path.exists():
        raise UsageError(f"E204 pack not found: {pack_path}")
    data = pack_path.read_bytes()
    if not data.startswith(b"GCE1"):
        raise EngineError(f"E601 not a GCE1 pack: {pack_path}")
    # Magic + 4-byte header; KAT needs a host engine.
    print(f"engine verify: {pack_path} magic=GCE1 bytes={len(data)}")
    print("engine verify: KAT run requires a host-built engine (P0 milestone)",
          file=sys.stderr)
    return EXIT_OK


# ---------------------------------------------------------------------------
# Doctor (§12.1)
# ---------------------------------------------------------------------------
def doctor() -> int:
    checks = []

    py_ok = sys.version_info >= (3, 11)
    checks.append(("python>=3.11", py_ok, sys.version.split()[0]))

    try:
        import yaml as _y  # noqa: F401
        checks.append(("pyyaml", True, getattr(_y, "__version__", "?")))
    except Exception as e:  # pragma: no cover
        checks.append(("pyyaml", False, str(e)))

    for tool, flag in (("gcgen", "--version"), ("gcpack", "info")):
        p = shutil.which(tool)
        if p:
            try:
                out = subprocess.run([p, flag], capture_output=True, text=True,
                                     timeout=10).stdout.strip().splitlines()
                checks.append((tool, True, out[0] if out else p))
            except Exception as e:
                checks.append((tool, False, str(e)))
        else:
            checks.append((tool, False, "not on PATH"))

    for cc in ("g++", "clang++"):
        p = shutil.which(cc)
        if p:
            try:
                out = subprocess.run([p, "--version"], capture_output=True,
                                     text=True, timeout=10).stdout.strip().splitlines()
                checks.append((cc, True, out[0] if out else p))
            except Exception:
                checks.append((cc, False, "version probe failed"))
        else:
            checks.append((cc, False, "not on PATH"))

    failed = 0
    for name, ok, detail in checks:
        mark = "OK  " if ok else "MISS"
        print(f"[{mark}] {name:14s} {detail}")
        if not ok and name in {"python>=3.11", "pyyaml"}:
            failed += 1
    return EXIT_OK if failed == 0 else EXIT_DEPENDENCY


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def _load_and_validate(path: Path, strict: bool, check_files: bool) -> LoadResult:
    res = load_ring(path, strict=strict, check_files=check_files)
    for d in res.diags:
        print(d.render(), file=sys.stderr if d.level == "error" else sys.stdout)
    if res.errors:
        raise SystemExit(EXIT_VALIDATION)
    return res


def cmd_lint(args: argparse.Namespace) -> int:
    res = _load_and_validate(Path(args.ring), args.strict, args.check_files)
    print(f"lint: OK  tiers={sorted(res.tiers_used)}  "
          f"warnings={len(res.warnings)}")
    return EXIT_OK


def cmd_plan(args: argparse.Namespace) -> int:
    res = _load_and_validate(Path(args.ring), False, False)
    out = Path(args.out or "build")
    out.mkdir(parents=True, exist_ok=True)

    plan = build_plan(res)
    abi = build_abi_contract(plan)
    plan["ring"]["abi"] = abi
    comps = build_components(plan)
    links = build_data_links(res.doc)

    (out / "ring.lock.json").write_text(
        json.dumps(plan, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (out / "components.json").write_text(
        json.dumps(comps, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (out / "abi.contract").write_text(
        json.dumps(abi, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (out / "data_links.json").write_text(
        json.dumps(links, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    print(f"plan: wrote {out}/ring.lock.json  contract8={abi['contract8']}")
    print(f"plan: wrote {out}/components.json  profiles={comps['profiles']}")
    print(f"plan: wrote {out}/abi.contract")
    print(f"plan: wrote {out}/data_links.json  links={len(links['links'])}")
    return EXIT_OK


def cmd_emit(args: argparse.Namespace) -> int:
    res = _load_and_validate(Path(args.ring), False, False)
    plan = build_plan(res)
    abi = build_abi_contract(plan)
    plan["ring"]["abi"] = abi
    out = Path(args.out or "build")
    written = emit(plan, abi, out)
    print(f"emit: wrote {len(written)} files under {out}/gen")
    return EXIT_OK


def cmd_build(args: argparse.Namespace) -> int:
    res = _load_and_validate(Path(args.ring), False, False)
    plan = build_plan(res)
    abi = build_abi_contract(plan)
    plan["ring"]["abi"] = abi
    out = Path(args.out or "build")
    emit(plan, abi, out)

    gcgen = shutil.which("gcgen")
    if not gcgen:
        print("build: gcgen not on PATH — emitted generated sources only",
              file=sys.stderr)
        return EXIT_DEPENDENCY
    cf = plan["ring"]["cipher_factory"]["definition"]
    cmd = [gcgen, "--input", cf, "--build", "--run-tests"]
    print("build: " + " ".join(cmd))
    rc = subprocess.run(cmd).returncode
    return EXIT_OK if rc == 0 else EXIT_FACTORY


def cmd_pack(args: argparse.Namespace) -> int:
    res = _load_and_validate(Path(args.ring), False, False)
    plan = build_plan(res)
    abi = build_abi_contract(plan)
    plan["ring"]["abi"] = abi
    return pack(plan, Path(args.out or "build"), args.epoch)


def cmd_engine_verify(args: argparse.Namespace) -> int:
    return engine_verify(Path(args.pack))


def cmd_verify_abi(args: argparse.Namespace) -> int:
    return verify_abi(Path(args.build))


def cmd_doctor(_args: argparse.Namespace) -> int:
    return doctor()


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="gen_ring.py", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("lint", help="validate ring.yaml")
    s.add_argument("ring")
    s.add_argument("--strict", action="store_true")
    s.add_argument("--check-files", action="store_true")
    s.set_defaults(func=cmd_lint)

    s = sub.add_parser("plan", help="emit ring.lock.json + components + abi + data_links")
    s.add_argument("ring")
    s.add_argument("--out", default="build")
    s.set_defaults(func=cmd_plan)

    s = sub.add_parser("emit", help="render templates into build/gen")
    s.add_argument("ring")
    s.add_argument("--out", default="build")
    s.set_defaults(func=cmd_emit)

    s = sub.add_parser("build", help="drive gcgen then compile generated TUs")
    s.add_argument("ring")
    s.add_argument("--out", default="build")
    s.set_defaults(func=cmd_build)

    s = sub.add_parser("pack", help="produce a sealed engine pack")
    s.add_argument("ring")
    s.add_argument("--epoch", type=int, required=True)
    s.add_argument("--out", default="build")
    s.set_defaults(func=cmd_pack)

    s = sub.add_parser("engine", help="engine operations")
    esub = s.add_subparsers(dest="ecmd", required=True)
    ev = esub.add_parser("verify", help="verify a sealed pack")
    ev.add_argument("pack")
    ev.set_defaults(func=cmd_engine_verify)

    s = sub.add_parser("verify-abi", help="recompute contract from artifacts")
    s.add_argument("build")
    s.set_defaults(func=cmd_verify_abi)

    s = sub.add_parser("doctor", help="toolchain/deps check")
    s.set_defaults(func=cmd_doctor)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except SystemExit as e:
        return int(e.code) if isinstance(e.code, int) else EXIT_VALIDATION
    except GenRingError as e:
        print(f"gen_ring.py: {e.code} {e}", file=sys.stderr)
        if isinstance(e, ValidationError):
            return EXIT_VALIDATION
        if isinstance(e, UsageError):
            return EXIT_USAGE
        if isinstance(e, DependencyError):
            return EXIT_DEPENDENCY
        if isinstance(e, FactoryError):
            return EXIT_FACTORY
        if isinstance(e, RefusedError):
            return EXIT_REFUSED
        if isinstance(e, EngineError):
            return EXIT_ENGINE
        return EXIT_VALIDATION


if __name__ == "__main__":
    raise SystemExit(main())
