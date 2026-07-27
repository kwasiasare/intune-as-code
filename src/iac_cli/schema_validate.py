"""JSON Schema validation for normalized policy documents."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError

from iac_cli.config import POLICY_SCHEMA_RELATIVE_PATH


class SchemaNotFoundError(RuntimeError):
    pass


def _default_schema_path() -> Path:
    here = Path(__file__).resolve()
    for parent in here.parents:
        candidate = parent / POLICY_SCHEMA_RELATIVE_PATH
        if candidate.exists():
            return candidate
    raise SchemaNotFoundError(
        f"Could not locate {POLICY_SCHEMA_RELATIVE_PATH} by walking up from {here}. "
        "Run iac from within a checkout of the intune-as-code repo, or pass "
        "--schema explicitly."
    )


@lru_cache(maxsize=8)
def _load_validator(schema_path: str) -> Draft202012Validator:
    with open(schema_path, encoding="utf-8") as fh:
        schema = json.load(fh)
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def get_validator(schema_path: Path | None = None) -> Draft202012Validator:
    path = schema_path or _default_schema_path()
    return _load_validator(str(path))


@dataclass
class ValidationResult:
    path: Path
    ok: bool
    errors: list[str] = field(default_factory=list)


def _format_error(err: ValidationError) -> str:
    location = "$" + "".join(
        f"[{p!r}]" if isinstance(p, str) else f"[{p}]" for p in err.absolute_path
    )
    return f"{location}: {err.message}"


def validate_document(doc: dict, *, schema_path: Path | None = None) -> list[str]:
    """Return a list of human-readable error strings (empty == valid)."""
    validator = get_validator(schema_path)
    errors = sorted(validator.iter_errors(doc), key=lambda e: list(e.absolute_path))
    return [_format_error(e) for e in errors]


def validate_file(path: Path, *, schema_path: Path | None = None) -> ValidationResult:
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except json.JSONDecodeError as exc:
        return ValidationResult(path=path, ok=False, errors=[f"invalid JSON: {exc}"])

    errors = validate_document(doc, schema_path=schema_path)

    # Cross-field consistency checks the JSON Schema alone can't express.
    errors.extend(_consistency_errors(path, doc))

    return ValidationResult(path=path, ok=not errors, errors=errors)


def _consistency_errors(path: Path, doc: dict) -> list[str]:
    from iac_cli.policy_store import SLUG_HASH_SUFFIX_RE, slugify

    problems: list[str] = []
    category_dir = path.parent.name
    doc_category = doc.get("category")
    if doc_category and doc_category != category_dir:
        problems.append(
            f"category '{doc_category}' does not match directory 'policies/{category_dir}/'"
        )

    name = doc.get("name")
    if name:
        expected_stem = slugify(name)
        if path.stem != expected_stem:
            # `save_policy` appends a short hash suffix to disambiguate a
            # slug collision between two distinct policy names (see
            # policy_store.save_policy) -- accept "<slug>-<6 hex chars>" as
            # well as the bare slug.
            suffix = path.stem[len(expected_stem) :] if path.stem.startswith(expected_stem) else ""
            if not SLUG_HASH_SUFFIX_RE.match(suffix):
                problems.append(
                    f"filename '{path.name}' does not match slugified name "
                    f"'{expected_stem}.json' (name={name!r})"
                )
    return problems
