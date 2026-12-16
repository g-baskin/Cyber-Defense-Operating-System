"""Validate documents against the vendored official OSCAL 1.2.3 assessment-results schema."""

from __future__ import annotations

import hashlib
import json
from functools import cache
from pathlib import Path
from typing import Any

from jsonschema import Draft7Validator, FormatChecker

SCHEMA_PATH = Path(__file__).parent / "oscal" / "oscal_assessment-results_schema-1.2.3.json"
SCHEMA_SHA256 = "4034e2032332dbf597e59e0646ec16c2c31df992962490371e91f47b219ff42c"
# OSCAL TokenDatatype (XML NCName subset) written with Unicode property escapes. Python ``re``
# has no \p{..}; [^\W\d_] is a Unicode letter and [^\W_] a Unicode letter or digit.
_UNICODE_TOKEN = "^(\\p{L}|_)(\\p{L}|\\p{N}|[.\\-_])*$"
_PYTHON_TOKEN = "^(?:[^\\W\\d_]|_)(?:[^\\W_]|[.\\-_])*$"


def _translate(node: Any) -> Any:
    if isinstance(node, dict):
        return {
            k: (_PYTHON_TOKEN if k == "pattern" and v == _UNICODE_TOKEN else _translate(v))
            for k, v in node.items()
        }
    if isinstance(node, list):
        return [_translate(v) for v in node]
    return node


@cache
def validator() -> Draft7Validator:
    raw = SCHEMA_PATH.read_bytes()
    if hashlib.sha256(raw).hexdigest() != SCHEMA_SHA256:
        raise RuntimeError("vendored OSCAL schema digest mismatch")
    schema = _translate(json.loads(raw))
    Draft7Validator.check_schema(schema)
    return Draft7Validator(schema, format_checker=FormatChecker())


def errors(document: Any) -> list[str]:
    return sorted(
        f"{'/'.join(str(p) for p in e.absolute_path)}: {e.message}"
        for e in validator().iter_errors(document)
    )
