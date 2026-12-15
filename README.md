# Feature Flag SDK with Targeting Rules

An in-process feature-flag SDK. Flags are evaluated **locally**, in about 7–12 µs, against a cached
config snapshot. That covers:

- attribute targeting with composable rules
- reusable segments and prerequisites
- deterministic percentage rollouts and multivariate experiments

It **fails closed** when the control plane is unreachable for too long.

```python
from flagkit.client import FlagClient

flags = FlagClient("https://flags.example/v1/flags", sdk_key=KEY, cache_path="/var/cache/flags.json").start()

if flags.bool("new-checkout", {"key": user.id, "country": user.country, "email": user.email}, default=False):
    ...                                   # default = the SAFE value, served whenever the SDK can't decide
```

## Tech stack

- Python 3.11+
- httpx (control-plane polling)
- FastAPI and uvicorn (`server` extra, control plane)
- hashlib SHA-256 (rollout bucketing), dataclasses and StrEnum from the standard library
- pytest and ruff (`dev` extra), GitHub Actions

## Project structure

```
src/flagkit/
  client.py            FlagClient: ETag polling, disk cache, staleness, overrides, exposure events
  config.py            Snapshot, Flag and Rule parsing; evaluation order; bucketing; Reason codes
  rules.py             targeting operators and composite nodes (all, any, not, segment, clause)
  control_plane.py     FastAPI control plane: GET with ETag, validated PUT
  example_config.json  sample config: segments, rollout, experiment, semver, prerequisite
tests/test_flags.py          the test suite
.github/workflows/ci.yml     ruff and pytest on every push and pull request
```

## Class design

```mermaid
classDiagram
    class Node { <<interface>> matches(ctx, segments) bool }
    class Clause { attr; op; values; pattern }
    class All { children }
    class Any_ { children }
    class Not { child }
    class InSegment { name }
    Node <|.. Clause
    Node <|.. All
    Node <|.. Any_
    Node <|.. Not
    Node <|.. InSegment
    All o-- Node
    Any_ o-- Node
    Not o-- Node
    class Snapshot { version; flags; segments }
    class Flag { enabled; variants; off_variant; rules; fallthrough; prerequisites; salt }
    class Rule { id; condition: Node; serve: Serve }
    class Serve { variant | rollout(weights); bucket_by }
    class FlagClient { refresh(); snapshot(); detail(); bool(); override(); flush() }
    Snapshot o-- Flag
    Flag o-- Rule
    Rule --> Node
    Rule --> Serve
    FlagClient --> Snapshot : atomic swap
```

The rule engine follows the **Interpreter** pattern over a **Composite** tree. JSON conditions are
parsed once, when a config arrives, into frozen nodes (`all` / `any` / `not` / `segment` /
clause), so evaluation never parses anything.

### Operators

| Kind | Operators |
|---|---|
| Equality | `eq`, `neq`, `in`, `not_in` |
| Strings | `contains`, `starts_with`, `ends_with`, `matches` (regex) |
| Numbers | `gt`, `gte`, `lt`, `lte` |
| Versions | `semver_gte`, `semver_lt` (so 5.10 > 5.2) |
| Dates | `before`, `after` |

### Evaluation order

1. A missing flag returns the caller's default.
2. The kill switch returns `off_variant`.
3. Unmet prerequisites return `off_variant`.
4. Otherwise the **first matching rule** decides, then the fallthrough.

Every result carries a **reason** (`RULE_MATCH` + rule id, `FALLTHROUGH`, `OFF`, `STALE`, …) and the
config version, for debugging and experiment analysis.

## Design decisions

### Rollouts are deterministic

A user's bucket is `sha256("{salt}.{flag}.{user}")[:15] mod 100000`. It depends only on the user
and the flag: never on the pod, the process or the config version. This was tested in four ways:

| Test | Result |
|---|---|
| Rollout accuracy (100k users, 50/25/25 split) | within 1% |
| Growing a rollout from 10% to 20% | **sticky**: everyone who had it at 10% still has it |
| Two flags, each at 50% | overlap ≈ 25%, so experiments aren't correlated |
| 3 replicas evaluating 2,000 users | identical answers |

The hash is a cross-language contract: any SDK, in any language, that implements the same hash
assigns users the same variants.

### Fail closed, but not too eagerly

| Situation | Behaviour |
|---|---|
| No config loaded yet | the caller's default (`CLIENT_NOT_READY`) |
| Control plane down, cached config younger than `max_stale_s` | keeps serving the **last known good** config |
| Control plane down longer than `max_stale_s` | the caller's defaults (`STALE`), and recovers by itself when the plane returns |
| Pod restarts while the control plane is down | boots from the **disk cache**. The cache's age counts toward `max_stale_s`, so an ancient cache can't bring back old flags. A corrupt cache is ignored. |
| Control plane sends invalid rules, garbage, or an *older* version (a lagging replica) | **rejected**: the last good snapshot stays |

### Strict parsing

Any of these rejects the *whole* document, so a dashboard typo can't quietly turn a rule into
"matches nobody" or "matches everybody":

- an unknown operator
- an unknown segment or variant
- rollout weights that don't add up to 100
- a prerequisite cycle
- a nested-quantifier regex such as `(a+)+` (backtracking DoS)

The control plane runs the same validation on `PUT` (422), and requires the version to increase
(409).

### Consistency

- Config updates are an atomic swap of an immutable `Snapshot`.
- `client.snapshot()` pins one version for a whole request, so two flag checks in the same request
  never see different configs mid-rollout (tested).
- Polling uses `ETag` / `If-None-Match`, so an unchanged config is a 304 with no body.

### Other safety

- **Type safety:** asking `bool()` for an int flag returns the default with reason `TYPE_MISMATCH`.
  It never returns a surprise type.
- **Exposure events** for experiment analysis are deduplicated per (flag, variant, user) and
  batched. A failing analytics sink can't break evaluation.
- `override()` sets local overrides for tests and incident response.

## Getting started

Prerequisites: Python 3.11 or newer.

```bash
pip install -e ".[dev]"
pytest          # 34 tests
```

The control plane is an optional FastAPI app (`pip install -e ".[server]"`).
`create_app(initial_config, sdk_key=...)` in `src/flagkit/control_plane.py` returns the app, which
you can serve with any ASGI server. It serves `GET` with ETag and validated `PUT`.
`src/flagkit/example_config.json` shows segments, rule ordering, a regional rollout, a 3-way experiment,
semver targeting, a prerequisite and a numeric flag.

## Tests

`pytest` runs 34 tests in `tests/test_flags.py`, covering:

- **Rules:** rule order and reasons; ten operator edge cases (bools aren't numbers, semver isn't a
  string compare, multi-valued attributes, absent attributes, nested `not`/`any`); six kinds of
  invalid config; prerequisites and the kill switch.
- **Rollouts:** distribution, stickiness, independence, the hash contract, and a missing bucket
  attribute.
- **Client state:** not-ready fails closed; last known good, then stale, then recovery; ETag
  polling; rejected bad, old and garbage configs; disk bootstrap with staleness and a corrupt
  cache.
- **Consistency:** replica agreement and per-request snapshot pinning.
- **Other:** type mismatch and overrides; exposure deduplication and sink failure; control-plane
  validation; evaluation under 50 µs.

## Limits

- The default `sdk_key` in `create_app` is `sdk-demo`. Set a real key in any deployment.
- The control plane is a small reference implementation, not a hardened service.

## License

MIT, as declared in `pyproject.toml`.
