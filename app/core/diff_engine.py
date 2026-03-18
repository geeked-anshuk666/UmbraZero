"""Deterministic diff engine: compares observed traffic against the baseline OpenAPI spec."""
import json
from pathlib import Path
from dataclasses import dataclass

_BASELINE_PATH = Path(__file__).parent / "baseline_openapi.json"


@dataclass
class ShadowEndpoint:
    method: str
    path: str


def _load_documented_routes() -> set[tuple[str, str]]:
    """Returns a set of (METHOD, /path) tuples from the baseline spec."""
    spec = json.loads(_BASELINE_PATH.read_text())
    routes: set[tuple[str, str]] = set()
    for path, methods in spec.get("paths", {}).items():
        for method in methods:
            routes.add((method.upper(), _normalize_path(path)))
    return routes


def _normalize_path(path: str) -> str:
    """Replace OpenAPI path params {id} with a wildcard for matching."""
    import re
    return re.sub(r"\{[^}]+\}", "*", path)


def _match_documented(observed_path: str, documented: set[tuple[str, str]], method: str) -> bool:
    """Check if an observed (method, path) matches any documented route."""
    import fnmatch
    for doc_method, doc_pattern in documented:
        if doc_method != method:
            continue
        if fnmatch.fnmatch(observed_path, doc_pattern):
            return True
    return False


def detect_shadow_apis(logs: list[dict]) -> list[ShadowEndpoint]:
    """
    Given a list of {'method': str, 'path': str} log entries,
    returns a list of ShadowEndpoints not found in the baseline spec.
    """
    documented = _load_documented_routes()
    shadows: list[ShadowEndpoint] = []
    seen: set[tuple[str, str]] = set()

    for entry in logs:
        method = entry["method"].upper()
        path = entry["path"]
        key = (method, path)

        if key in seen:
            continue
        seen.add(key)

        if not _match_documented(path, documented, method):
            shadows.append(ShadowEndpoint(method=method, path=path))

    return shadows
