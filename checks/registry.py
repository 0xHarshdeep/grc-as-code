"""Check registry: a check is a pure function (evidence, params) -> result dict."""
from __future__ import annotations

from typing import Callable

REGISTRY: dict[str, Callable] = {}


def check(name: str):
    def deco(fn: Callable) -> Callable:
        if name in REGISTRY:
            raise ValueError(f"duplicate check name {name!r}")
        REGISTRY[name] = fn
        return fn

    return deco
