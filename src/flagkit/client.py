"""The SDK client: in-process evaluation over a cached, immutable snapshot.

    flags = FlagClient("https://flags.example/v1/flags", sdk_key="...", cache_path="/var/cache/flags.json")
    flags.start()                                   # background polling with ETags
    if flags.bool("new-checkout", {"key": user.id, "country": "US"}, default=False): ...

Failure policy ("fail closed"):
  * no config ever loaded              → every flag returns the caller's default  (CLIENT_NOT_READY)
  * control plane down, config fresh   → keep serving the last known good config
  * control plane down > max_stale_s   → caller's defaults again                  (STALE)
  * control plane returns garbage      → rejected; last known good config stays
The caller's default is therefore the *safe* value: `False` for a risky new feature.

At start-up a disk cache (last known good config) lets a pod serve flags even if the control
plane is down while it boots; its age counts toward max_stale_s.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

import httpx

from .config import Detail, Reason, Snapshot, evaluate, parse_config
from .rules import RuleError

log = logging.getLogger("flagkit")


class FlagClient:
    def __init__(self, url: str, sdk_key: str = "", *, http: httpx.Client | None = None, poll_interval_s: float = 30.0,
                 max_stale_s: float = 300.0, cache_path: str | Path | None = None,
                 on_exposure: Callable[[list[dict[str, Any]]], None] | None = None,
                 clock: Callable[[], float] = time.time):
        self.url, self.sdk_key = url, sdk_key
        self.http = http or httpx.Client(timeout=5)
        self.poll_interval_s, self.max_stale_s, self.clock = poll_interval_s, max_stale_s, clock
        self.cache_path = Path(cache_path) if cache_path else None
        self.on_exposure = on_exposure
        self._snap: Snapshot | None = None
        self._fresh_at = 0.0  # last time the control plane confirmed our config (200 or 304)
        self._etag: str | None = None
        self._overrides: dict[str, Any] = {}
        self._seen: OrderedDict[tuple, None] = OrderedDict()
        self._events: list[dict[str, Any]] = []
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.stats = {"fetch_ok": 0, "not_modified": 0, "fetch_error": 0, "rejected": 0}
        self._load_disk_cache()

    # ---- data source ---------------------------------------------------------------------------
    def refresh(self) -> bool:
        """One poll. Returns True if the control plane answered (200 or 304)."""
        headers = {"authorization": f"Bearer {self.sdk_key}"} if self.sdk_key else {}
        if self._etag:
            headers["if-none-match"] = self._etag
        try:
            r = self.http.get(self.url, headers=headers)
        except httpx.HTTPError as exc:
            self.stats["fetch_error"] += 1
            log.warning("flag fetch failed: %s", type(exc).__name__)
            return False
        if r.status_code == 304:
            self.stats["not_modified"] += 1
            self._fresh_at = self.clock()
            return True
        if r.status_code != 200:
            self.stats["fetch_error"] += 1
            return False
        try:
            raw = r.json()
            snap = parse_config(raw)
        except (ValueError, RuleError) as exc:  # bad JSON or a bad rule: never replace good config with it
            self.stats["rejected"] += 1
            log.error("rejected flag config: %s", exc)
            return False
        if self._snap is not None and snap.version < self._snap.version:
            self.stats["rejected"] += 1  # a lagging replica of the control plane must not roll us back
            return False
        self._snap, self._etag, self._fresh_at = snap, r.headers.get("etag"), self.clock()  # atomic swap
        self.stats["fetch_ok"] += 1
        self._save_disk_cache(raw)
        return True

    def start(self) -> FlagClient:
        self.refresh()
        self._thread = threading.Thread(target=self._loop, name="flagkit-poller", daemon=True)
        self._thread.start()
        return self

    def _loop(self) -> None:
        while not self._stop.wait(self.poll_interval_s):
            self.refresh()
            self.flush()

    def close(self) -> None:
        self._stop.set()
        self.flush()

    def _load_disk_cache(self) -> None:
        if not (self.cache_path and self.cache_path.exists()):
            return
        try:
            doc = json.loads(self.cache_path.read_text(encoding="utf-8"))
            self._snap, self._fresh_at = parse_config(doc["config"]), float(doc["saved_at"])
        except (ValueError, KeyError, RuleError):
            log.error("ignoring corrupt flag cache %s", self.cache_path)

    def _save_disk_cache(self, raw: Mapping[str, Any]) -> None:
        if self.cache_path:
            tmp = self.cache_path.with_suffix(".tmp")
            tmp.write_text(json.dumps({"saved_at": self.clock(), "config": raw}), encoding="utf-8")
            tmp.replace(self.cache_path)

    # ---- state ---------------------------------------------------------------------------------
    @property
    def ready(self) -> bool:
        return self._snap is not None

    @property
    def stale(self) -> bool:
        return self._snap is not None and self.clock() - self._fresh_at > self.max_stale_s

    @property
    def version(self) -> int | None:
        return self._snap.version if self._snap else None

    def snapshot(self) -> Snapshot | None:
        """Pin one snapshot for a whole request, so every flag check in it sees the same version."""
        return None if self.stale else self._snap

    def override(self, key: str, value: Any) -> None:
        """Local override, for tests and incident response."""
        self._overrides[key] = value

    # ---- evaluation ----------------------------------------------------------------------------
    def detail(self, key: str, ctx: Mapping[str, Any], default: Any, snap: Snapshot | None = None) -> Detail:
        if key in self._overrides:
            return Detail(self._overrides[key], None, Reason.OVERRIDE)
        if snap is None:
            if self._snap is None:
                return Detail(default, None, Reason.CLIENT_NOT_READY)
            if self.stale:
                return Detail(default, None, Reason.STALE, version=self._snap.version)
            snap = self._snap
        d = evaluate(snap, key, ctx, default)
        if default is not None and d.reason not in (Reason.FLAG_NOT_FOUND,) and type(d.value) is not type(default) \
                and not (isinstance(default, float) and isinstance(d.value, int)):
            return Detail(default, None, Reason.TYPE_MISMATCH, version=snap.version)
        if d.variant is not None:
            self._expose(key, d, ctx)
        return d

    def value(self, key: str, ctx: Mapping[str, Any], default: Any, snap: Snapshot | None = None) -> Any:
        return self.detail(key, ctx, default, snap).value

    def bool(self, key: str, ctx: Mapping[str, Any], default: bool = False, snap: Snapshot | None = None) -> bool:
        return self.value(key, ctx, default, snap)

    # ---- exposure events (for experiment analysis) --------------------------------------------
    def _expose(self, key: str, d: Detail, ctx: Mapping[str, Any]) -> None:
        if self.on_exposure is None:
            return
        ident = (key, d.variant, ctx.get("key"))
        if ident in self._seen:  # dedupe: hot paths evaluate the same flag thousands of times
            self._seen.move_to_end(ident)
            return
        self._seen[ident] = None
        if len(self._seen) > 10_000:
            self._seen.popitem(last=False)
        self._events.append({"flag": key, "variant": d.variant, "key": ctx.get("key"), "reason": d.reason.value,
                             "rule": d.rule_id, "version": d.version, "ts": self.clock()})
        if len(self._events) >= 500:
            self.flush()

    def flush(self) -> None:
        if self._events and self.on_exposure:
            batch, self._events = self._events, []
            try:
                self.on_exposure(batch)
            except Exception:  # analytics must never break flag evaluation
                log.exception("exposure sink failed")
