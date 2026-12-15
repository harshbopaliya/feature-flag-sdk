import copy
import json
import time
from importlib import resources

import httpx
import pytest
from fastapi.testclient import TestClient

from flagkit.client import FlagClient
from flagkit.config import BUCKETS, Reason, bucket, evaluate, parse_config
from flagkit.control_plane import create_app
from flagkit.rules import RuleError

CONFIG = json.loads((resources.files("flagkit") / "example_config.json").read_text())
SNAP = parse_config(CONFIG)


class Clock:
    def __init__(self):
        self.t = 1_700_000_000.0

    def __call__(self):
        return self.t


def ev(key, ctx, default=False):
    return evaluate(SNAP, key, ctx, default)


# ---- rules ---------------------------------------------------------------------------------------
def test_rule_order_and_reasons():
    competitor_beta = {"key": "u", "email": "x@competitor.example", "beta": True}
    assert ev("new-checkout", competitor_beta).rule_id == "block-competitors"  # first match wins
    assert ev("new-checkout", {"key": "u", "beta": True}).rule_id == "beta"
    assert ev("new-checkout", {"key": "u", "country": "FR"}).reason == Reason.FALLTHROUGH
    assert ev("nope", {"key": "u"}, "safe").reason == Reason.FLAG_NOT_FOUND


@pytest.mark.parametrize(("cond", "ctx", "expected"), [
    ({"attr": "age", "op": "gte", "values": [18]}, {"age": 18}, True),
    ({"attr": "age", "op": "gt", "values": [18]}, {"age": "17"}, False),
    ({"attr": "age", "op": "gt", "values": [18]}, {"age": True}, False),  # bools aren't numbers
    ({"attr": "v", "op": "semver_gte", "values": ["5.2.0"]}, {"v": "5.10.1"}, True),  # not string compare
    ({"attr": "signup", "op": "before", "values": ["2024-01-01T00:00:00Z"]}, {"signup": "2023-06-01T00:00:00+00:00"}, True),
    ({"attr": "groups", "op": "in", "values": ["admins"]}, {"groups": ["dev", "admins"]}, True),  # multi-valued
    ({"attr": "email", "op": "matches", "values": [r"^qa\+\d+@"]}, {"email": "qa+7@x.io"}, True),
    ({"attr": "plan", "op": "neq", "values": ["free"]}, {}, True),  # absent attr: negative ops match
    ({"attr": "plan", "op": "eq", "values": ["free"]}, {}, False),
    ({"not": {"any": [{"attr": "a", "op": "eq", "values": [1]}, {"attr": "b", "op": "eq", "values": [2]}]}}, {"a": 3}, True),
])
def test_operators(cond, ctx, expected):
    doc = {"version": 1, "flags": {"f": {"rules": [{"if": cond, "variant": "on"}]}}}
    assert (evaluate(parse_config(doc), "f", {"key": "u", **ctx}, False).variant == "on") is expected


@pytest.mark.parametrize(("bad", "msg"), [
    ({"rules": [{"if": {"attr": "a", "op": "equals", "values": [1]}, "variant": "on"}]}, "unknown operator"),
    ({"rules": [{"if": {"attr": "a", "op": "matches", "values": ["(a+)+$"]}, "variant": "on"}]}, "unsafe"),
    ({"rules": [{"if": {"segment": "ghost"}, "variant": "on"}]}, "unknown segment"),
    ({"fallthrough": {"rollout": {"on": 60, "off": 30}}}, "sum to 90"),
    ({"fallthrough": {"variant": "maybe"}}, "unknown variant"),
    ({"prerequisites": [{"flag": "f", "variant": "on"}]}, "cycle"),
])
def test_invalid_configs_are_rejected(bad, msg):
    with pytest.raises(RuleError, match=msg):
        parse_config({"version": 1, "flags": {"f": bad}})


def test_prerequisites_and_kill_switch():
    assert ev("checkout-upsell", {"key": "u", "beta": True}).value is True
    assert ev("checkout-upsell", {"key": "u", "country": "FR"}).reason == Reason.PREREQUISITE_FAILED
    killed = copy.deepcopy(CONFIG)
    killed["flags"]["new-checkout"]["enabled"] = False
    assert evaluate(parse_config(killed), "new-checkout", {"key": "u", "beta": True}, False).reason == Reason.OFF


# ---- rollouts ------------------------------------------------------------------------------------
def test_rollout_distribution_is_accurate():
    n = 100_000
    counts = {"control": 0, "a": 0, "b": 0}
    for i in range(n):
        counts[ev("search-ranker", {"key": f"user-{i}"}, "x").variant] += 1
    assert abs(counts["control"] / n - 0.50) < 0.01 and abs(counts["a"] / n - 0.25) < 0.01


def test_growing_a_rollout_is_sticky():
    def on_users(pct):
        doc = {"version": 1, "flags": {"f": {"fallthrough": {"rollout": {"on": pct, "off": 100 - pct}}}}}
        snap = parse_config(doc)
        return {i for i in range(20_000) if evaluate(snap, "f", {"key": i}, False).value}

    ten, twenty = on_users(10), on_users(20)
    assert ten <= twenty  # nobody who had the feature at 10% loses it at 20%
    assert abs(len(twenty) / 20_000 - 0.2) < 0.015


def test_flags_are_bucketed_independently():
    a = {i for i in range(20_000) if bucket("x", "flag-a", i) < BUCKETS // 2}
    b = {i for i in range(20_000) if bucket("x", "flag-b", i) < BUCKETS // 2}
    assert abs(len(a & b) / 20_000 - 0.25) < 0.02  # 50% x 50%: no correlation between experiments


def test_bucket_is_a_stable_cross_language_contract():
    # sha256("salt.flag.user-42")[:15] as int mod 100000: any SDK must produce these numbers
    assert bucket("salt", "flag", "user-42") == int(__import__("hashlib").sha256(b"salt.flag.user-42").hexdigest()[:15], 16) % 100_000
    assert [bucket("s", "f", k) for k in ("a", "b", "c")] == [bucket("s", "f", k) for k in ("a", "b", "c")]


def test_missing_bucket_attribute_is_served_off():
    assert ev("search-ranker", {"platform": "web"}, "x").reason == Reason.MISSING_BUCKET_ATTRIBUTE


# ---- client: caching, failure modes, consistency -------------------------------------------------------
@pytest.fixture
def plane():
    app = create_app(copy.deepcopy(CONFIG))
    return TestClient(app), app.state.cp


def client(http, clock=None, **kw):
    return FlagClient("http://testserver/v1/flags", "sdk-demo", http=http, clock=clock or Clock(), **kw)


def test_not_ready_fails_closed(plane):
    http, cp = plane
    cp["up"] = False
    c = client(http)
    assert not c.refresh()
    d = c.detail("new-checkout", {"key": "u", "beta": True}, False)
    assert d.value is False and d.reason == Reason.CLIENT_NOT_READY


def test_last_known_good_then_stale(plane):
    http, cp = plane
    clock = Clock()
    c = client(http, clock, max_stale_s=300)
    assert c.refresh()
    beta = {"key": "u", "beta": True}
    cp["up"] = False  # control plane goes down
    clock.t += 200
    assert not c.refresh() and c.bool("new-checkout", beta) is True  # still serving cached config
    clock.t += 200
    d = c.detail("new-checkout", beta, False)
    assert d.value is False and d.reason == Reason.STALE  # too old: fail closed
    cp["up"] = True
    assert c.refresh() and c.bool("new-checkout", beta) is True  # recovers by itself


def test_etag_polling(plane):
    http, _ = plane
    c = client(http)
    c.refresh()
    c.refresh()
    assert c.stats["fetch_ok"] == 1 and c.stats["not_modified"] == 1


def test_bad_config_and_rollback_are_rejected():
    clock, docs = Clock(), [CONFIG, {"version": 8, "flags": {"f": {"fallthrough": {"variant": "zzz"}}}},
                            {**CONFIG, "version": 3}, "not json"]

    def handler(req):
        doc = docs.pop(0)
        return httpx.Response(200, content=doc if isinstance(doc, str) else json.dumps(doc))

    c = FlagClient("http://cp/v1/flags", http=httpx.Client(transport=httpx.MockTransport(handler)), clock=clock)
    assert c.refresh() and c.version == 7
    assert not c.refresh() and not c.refresh() and not c.refresh()  # invalid, older version, garbage
    assert c.version == 7 and c.stats["rejected"] == 3


def test_disk_bootstrap_when_control_plane_is_down_at_startup(plane, tmp_path):
    http, cp = plane
    clock, cache = Clock(), tmp_path / "flags.json"
    client(http, clock, cache_path=cache).refresh()
    cp["up"] = False
    restarted = client(http, clock, cache_path=cache, max_stale_s=300)
    assert not restarted.refresh()
    assert restarted.ready and restarted.bool("new-checkout", {"key": "u", "beta": True}) is True
    clock.t += 301  # the cache's age counts: an ancient cache doesn't resurrect old flags forever
    assert restarted.detail("new-checkout", {"key": "u", "beta": True}, False).reason == Reason.STALE
    cache.write_text("{corrupt", encoding="utf-8")
    assert not client(http, clock, cache_path=cache).ready  # a corrupt cache is ignored, not fatal


def test_replicas_agree(plane):
    http, _ = plane
    pods = [client(http) for _ in range(3)]
    for p in pods:
        p.refresh()
    for i in range(2_000):
        ctx = {"key": f"u{i}", "country": "US"}
        assert len({p.value("new-checkout", ctx, False) for p in pods}) == 1


def test_snapshot_pins_a_request_to_one_version(plane):
    http, _ = plane
    c = client(http)
    c.refresh()
    snap = c.snapshot()
    newer = copy.deepcopy(CONFIG)
    newer["version"] = 8
    newer["flags"]["new-checkout"]["enabled"] = False
    http.put("/v1/flags", json=newer)
    c.refresh()
    ctx = {"key": "u", "beta": True}
    assert c.bool("new-checkout", ctx, snap=snap) is True  # request started on v7, stays on v7
    assert c.bool("new-checkout", ctx) is False and c.version == 8


def test_type_mismatch_and_overrides(plane):
    http, _ = plane
    c = client(http)
    c.refresh()
    assert c.detail("max-cart-items", {"key": "u", "plan": "enterprise"}, 50).value == 200
    d = c.detail("max-cart-items", {"key": "u"}, False)  # asked for a bool, flag is an int
    assert d.reason == Reason.TYPE_MISMATCH and d.value is False
    c.override("new-checkout", True)
    assert c.detail("new-checkout", {"key": "x"}, False).reason == Reason.OVERRIDE


def test_exposures_are_deduplicated_and_sink_errors_contained(plane):
    http, _ = plane
    batches = []
    c = client(http, on_exposure=batches.append)
    c.refresh()
    for _ in range(100):
        c.bool("new-checkout", {"key": "u1", "beta": True})
    c.bool("new-checkout", {"key": "u2", "beta": True})
    c.flush()
    assert len(batches[0]) == 2 and batches[0][0]["rule"] == "beta" and batches[0][0]["version"] == 7

    def broken(batch):
        raise RuntimeError("analytics down")

    c.on_exposure = broken
    c.bool("new-checkout", {"key": "u3", "beta": True})
    c.flush()  # no exception


def test_control_plane_validates_updates(plane):
    http, _ = plane
    assert http.put("/v1/flags", json={"version": 9, "flags": {"f": {"fallthrough": {"variant": "zzz"}}}}).status_code == 422
    assert http.put("/v1/flags", json={**CONFIG, "version": 7}).status_code == 409
    assert http.get("/v1/flags").status_code == 401


def test_evaluation_is_fast():
    ctx = {"key": "u", "country": "US", "email": "a@b.example"}
    t0 = time.perf_counter()
    for _ in range(50_000):
        evaluate(SNAP, "new-checkout", ctx, False)
    per_eval_us = (time.perf_counter() - t0) / 50_000 * 1e6
    assert per_eval_us < 50, per_eval_us
