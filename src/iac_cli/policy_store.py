"""Read/write policies/{category}/*.json in the repo."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from pathlib import Path

from iac_cli.config import CATEGORIES
from iac_cli.normalize import canonical_json

_SLUG_STRIP_RE = re.compile(r"[^a-z0-9]+")


def slugify(name: str) -> str:
    slug = _SLUG_STRIP_RE.sub("-", name.strip().lower()).strip("-")
    return slug or "policy"


def policies_root(repo_root: Path) -> Path:
    return repo_root / "policies"


def iter_policy_files(repo_root: Path, category: str | None = None) -> Iterator[Path]:
    root = policies_root(repo_root)
    categories = [category] if category else list(CATEGORIES)
    for cat in categories:
        cat_dir = root / cat
        if not cat_dir.is_dir():
            continue
        yield from sorted(cat_dir.glob("*.json"))


def load_policy(path: Path) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def load_all(repo_root: Path, category: str | None = None) -> dict[tuple[str, str], dict]:
    """Return {(category, name): document} for every policy file on disk."""
    out: dict[tuple[str, str], dict] = {}
    for path in iter_policy_files(repo_root, category):
        doc = load_policy(path)
        out[(doc["category"], doc["name"])] = doc
    return out


def policy_file_path(repo_root: Path, category: str, name: str) -> Path:
    return policies_root(repo_root) / category / f"{slugify(name)}.json"


def save_policy(repo_root: Path, doc: dict) -> Path:
    path = policy_file_path(repo_root, doc["category"], doc["name"])
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(canonical_json(doc), encoding="utf-8")
    return path
