"""Flag configuration: parsed into an immutable Snapshot, and the evaluation algorithm.

Evaluation order for a flag:
    1. flag missing                       → caller's default   (reason FLAG_NOT_FOUND)
    2. flag disabled (kill switch)        → off_variant        (OFF)
    3. prerequisites not met              → off_variant        (PREREQUISITE_FAILED)
    4. first matching rule, in order      → its variant / rollout   (RULE_MATCH, rule id)
    5. nothing matched                    → fallthrough variant / rollout   (FALLTHROUGH)

Rollouts hash `salt.flag.bucket_by_value` with SHA-256 into 100 000 buckets. The bucket depends
only on the user and the flag, never on the pod, the process or the config version, so every
replica (and every SDK language using the same hash) puts a user in the same variant, and growing
a rollout from 10% to 20% keeps the first 10% in.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from .rules import Node, RuleError, parse

BUCKETS = 100_000


class Reason(StrEnum):
    OFF = "OFF"
    RULE_MATCH = "RULE_MATCH"
    FALLTHROUGH = "FALLTHROUGH"
    PREREQUISITE_FAILED = "PREREQUISITE_FAILED"
    FLAG_NOT_FOUND = "FLAG_NOT_FOUND"
    CLIENT_NOT_READY = "CLIENT_NOT_READY"  # no config yet: fail closed to the caller's default
    STALE = "STALE"  # config too old (control plane unreachable for too long): fail closed
    TYPE_MISMATCH = "TYPE_MISMATCH"
    MISSING_BUCKET_ATTRIBUTE = "MISSING_BUCKET_ATTRIBUTE"
    OVERRIDE = "OVERRIDE"


@dataclass(frozen=True)
class Detail:
    value: Any
    variant: str | None
    reason: Reason
    rule_id: str | None = None
    version: int | None = None


@dataclass(frozen=True)
class Serve:
    variant: str | None = None
    rollout: tuple[tuple[str, int], ...] = ()  # (variant, weight in buckets), weights sum to BUCKETS
    bucket_by: str = "key"


@dataclass(frozen=True)
class Rule:
    id: str
    condition: Node
    serve: Serve


@dataclass(frozen=True)
class Flag:
    key: str
    enabled: bool
    variants: Mapping[str, Any]
    off_variant: str
    fallthrough: Serve
    rules: tuple[Rule, ...]
    salt: str
    prerequisites: tuple[tuple[str, str], ...] = ()  # (flag key, required variant)


@dataclass(frozen=True)
class Snapshot:
    version: int
    flags: Mapping[str, Flag]
    segments: Mapping[str, Node] = field(default_factory=dict)


def bucket(salt: str, flag: str, value: Any) -> int:
    digest = hashlib.sha256(f"{salt}.{flag}.{value}".encode()).hexdigest()
    return int(digest[:15], 16) % BUCKETS


def _serve(raw: Mapping[str, Any], variants: Mapping[str, Any], where: str) -> Serve:
    if "variant" in raw:
        if raw["variant"] not in variants:
            raise RuleError(f"{where}: unknown variant {raw['variant']!r}")
        return Serve(variant=raw["variant"])
    rollout = raw.get("rollout")
    if not isinstance(rollout, Mapping) or not rollout:
        raise RuleError(f"{where}: needs 'variant' or 'rollout'")
    if unknown := set(rollout) - set(variants):
        raise RuleError(f"{where}: unknown variants {sorted(unknown)}")
    total = sum(rollout.values())
    if abs(total - 100) > 1e-9:
        raise RuleError(f"{where}: rollout percentages sum to {total}, not 100")
    weights, acc = [], 0
    items = list(rollout.items())
    for i, (v, pct) in enumerate(items):
        w = BUCKETS - acc if i == len(items) - 1 else round(pct * BUCKETS / 100)
        acc += w
        weights.append((v, w))
    return Serve(rollout=tuple(weights), bucket_by=raw.get("bucket_by", "key"))


def parse_config(raw: Mapping[str, Any]) -> Snapshot:
    """Strict: any error rejects the whole document (the client keeps its last good snapshot)."""
    if not isinstance(raw.get("version"), int):
        raise RuleError("config needs an integer 'version'")
    seg_raw = raw.get("segments", {})
    names = set(seg_raw)
    segments = {name: parse(cond, names) for name, cond in seg_raw.items()}
    flags = {}
    for key, f in raw.get("flags", {}).items():
        variants = f.get("variants", {"on": True, "off": False})
        if f.get("off_variant", "off") not in variants:
            raise RuleError(f"{key}: off_variant not in variants")
        rules = tuple(Rule(r.get("id", f"rule-{i}"), parse(r.get("if"), names), _serve(r, variants, f"{key}.rules[{i}]"))
                      for i, r in enumerate(f.get("rules", [])))
        prereq = tuple((p["flag"], p["variant"]) for p in f.get("prerequisites", []))
        flags[key] = Flag(key, bool(f.get("enabled", True)), dict(variants), f.get("off_variant", "off"),
                          _serve(f.get("fallthrough", {"variant": f.get("off_variant", "off")}), variants, f"{key}.fallthrough"),
                          rules, f.get("salt", key), prereq)
    for key, flag in flags.items():
        for dep, variant in flag.prerequisites:
            if dep not in flags or variant not in flags[dep].variants:
                raise RuleError(f"{key}: bad prerequisite {dep}={variant}")
    _check_cycles(flags)
    return Snapshot(raw["version"], flags, segments)


def _check_cycles(flags: Mapping[str, Flag]) -> None:
    state: dict[str, int] = {}

    def visit(k: str, path: tuple[str, ...]) -> None:
        if state.get(k) == 1:
            raise RuleError(f"prerequisite cycle: {' -> '.join((*path, k))}")
        if state.get(k) == 2:
            return
        state[k] = 1
        for dep, _ in flags[k].prerequisites:
            visit(dep, (*path, k))
        state[k] = 2

    for k in flags:
        visit(k, ())


def evaluate(snap: Snapshot, key: str, ctx: Mapping[str, Any], default: Any) -> Detail:
    flag = snap.flags.get(key)
    if flag is None:
        return Detail(default, None, Reason.FLAG_NOT_FOUND, version=snap.version)
    off = Detail(flag.variants[flag.off_variant], flag.off_variant, Reason.OFF, version=snap.version)
    if not flag.enabled:
        return off
    for dep, want in flag.prerequisites:
        if evaluate(snap, dep, ctx, None).variant != want:
            return Detail(off.value, off.variant, Reason.PREREQUISITE_FAILED, version=snap.version)
    for rule in flag.rules:
        if rule.condition.matches(ctx, snap.segments):
            return _resolve(flag, rule.serve, ctx, Reason.RULE_MATCH, rule.id, snap.version)
    return _resolve(flag, flag.fallthrough, ctx, Reason.FALLTHROUGH, None, snap.version)


def _resolve(flag: Flag, serve: Serve, ctx: Mapping[str, Any], reason: Reason, rule_id: str | None, version: int) -> Detail:
    if serve.variant is not None:
        return Detail(flag.variants[serve.variant], serve.variant, reason, rule_id, version)
    value = ctx.get(serve.bucket_by)
    if value is None:  # can't place an anonymous user deterministically: serve the off variant
        return Detail(flag.variants[flag.off_variant], flag.off_variant, Reason.MISSING_BUCKET_ATTRIBUTE, rule_id, version)
    b, acc = bucket(flag.salt, flag.key, value), 0
    for variant, weight in serve.rollout:
        acc += weight
        if b < acc:
            return Detail(flag.variants[variant], variant, reason, rule_id, version)
    variant = serve.rollout[-1][0]
    return Detail(flag.variants[variant], variant, reason, rule_id, version)
