"""A minimal control plane: serves the flag document with an ETag; PUT replaces it (validated)."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request, Response

from .config import parse_config
from .rules import RuleError


def create_app(initial: dict[str, Any], sdk_key: str = "sdk-demo") -> FastAPI:
    app = FastAPI(title="flag control plane")
    state = {"doc": initial, "up": True}

    def etag() -> str:
        return '"' + hashlib.sha256(json.dumps(state["doc"], sort_keys=True).encode()).hexdigest()[:16] + '"'

    @app.get("/v1/flags")
    def flags(authorization: str = Header(default=""), if_none_match: str = Header(default="")):
        if not state["up"]:
            raise HTTPException(503, "control plane unavailable")
        if authorization != f"Bearer {sdk_key}":
            raise HTTPException(401, "bad sdk key")
        tag = etag()
        if if_none_match == tag:
            return Response(status_code=304, headers={"etag": tag})
        return Response(json.dumps(state["doc"]), media_type="application/json", headers={"etag": tag})

    @app.put("/v1/flags")
    async def update(request: Request):
        doc = await request.json()
        try:
            parse_config(doc)  # validate server-side too: clients would reject it anyway
        except RuleError as exc:
            raise HTTPException(422, str(exc)) from None
        if doc["version"] <= state["doc"]["version"]:
            raise HTTPException(409, "version must increase")
        state["doc"] = doc
        return {"version": doc["version"]}

    app.state.cp = state
    return app
