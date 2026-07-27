"""Read/write policies/{category}/*.json in the repo."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterator
from pathlib import Path

from iac_cli.config import CATEGORIES
from iac_cli.normalize import canonical_json

_SLUG_STRIP_RE = re.compile(r"[^a-z0-9]+")

# Matches the short-hash suffix `save_policy` appends to disambiguate a
# slug collision, e.g. "asr-office-rules-a1b2c3" -> suffix "-a1b2c3". Kept
# in sync with `_short_hash` below and consumed by
# `schema_validate._consistency_errors` so a disambiguated filename still
# passes the filename/slug consistency check.
SLUG_HASH_SUFFIX_RE = re.compile(r"^-[0-9a-f]{6}$")


def slugify(name: str) -> str:
    slug = _SLUG_STRIP_RE.sub("-", name.strip().lower()).strip("-")
    return slug or "policy"


def _short_hash(category: str, name: str) -> str:
    return hashlib.sha1(f"{category}:{name}".encode()).hexdigest()[:6]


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


def save_policy(repo_root: Path, doc: dict, *, existing_slugs: dict[str, str] | None = None) -> Path:
    """Write `doc` to policies/{category}/{slug}.json.

    `existing_slugs`, if provided, is a mutable `{slug: name}` map the
    caller reuses across every `save_policy` call in the same batch (e.g.
    one `iac export` run) scoped to this doc's category. Two distinct
    policy names can slugify to the same value (`slugify` strips
    punctuation/case) -- without collision detection the second one
    silently overwrites the first. On collision, a short, stable hash of
    `category:name` is appended to the slug so both files coexist instead
    of one clobbering the other. Re-saving the *same* name again (e.g. an
    unchanged policy on a later export run) is not a collision and keeps
    its original slug.
    """
    category, name = doc["category"], doc["name"]
    slug = slugify(name)
    if existing_slugs is not None:
        prior_name = existing_slugs.get(slug)
        if prior_name is not None and prior_name != name:
            slug = f"{slug}-{_short_hash(category, name)}"
        existing_slugs[slug] = name
    path = policies_root(repo_root) / category / f"{slug}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(canonical_json(doc), encoding="utf-8")
    return path
