# G0-05 evidence: targeted OCSF 1.10.0 import and validator

Date: 2026-12-15. Scope: synthetic G1-G3 work authorized by the maintainer on 2026-12-15. Independent review: **not performed**.

## Source verification

| Item | Value |
| --- | --- |
| Tag / commit | `1.10` / `2d209039d9c476ab76e83fb58b6f99374d40a994` (`git ls-remote` confirms the tag points to this commit) |
| Archive used | `https://github.com/ocsf/ocsf-schema/archive/refs/tags/1.10.tar.gz` |
| SHA-256 | `59d2ca6f6419fb92d0521e9c188350ace7a9819e1d757854bc17352930f4f8db` (matches pin) |
| Not used | `.../archive/2d209039d9c476ab76e83fb58b6f99374d40a994.tar.gz` hashes to `5ef0278456d9ed3443e5391efd9661abe5a5a330f532fe32c1c4688a5e734f8d` (different top-level directory name), so it does not match the pin |
| License | Apache-2.0; upstream `LICENSE` copied verbatim, attribution `NOTICE` includes upstream NOTICE |

The archive was downloaded to a fresh temporary directory. The import script reads it once, verifies the pinned SHA-256 over those bytes, then extracts the same bytes itself into a temporary directory it controls. It uses a member filter that rejects absolute paths, `..`, symlinks, hardlinks, special files and members outside `ocsf-schema-1.10/`, and caps the archive at 64 MiB, extraction at 256 MiB and the archive at 20,000 members. It then reads only JSON, LICENSE and NOTICE from that directory. There is no `--source` option, so no unverified tree can be attributed to the pinned digest. Nothing from it was executed. The temporary directory was deleted afterwards.

## Import

```
UV_PYTHON=3.13.9 uv run python -I scripts/ocsf_targeted_import.py --archive <ocsf-1.10.tar.gz>
classes=3 objects=137 types=21 files=7
```

- Classes: `network_activity` (4001), `authentication` (3002), `api_activity` (6003). The extends chains, profile includes, dictionary types and enums are resolved, and the class/category/type_uid enums are class-specific.
- AI/agent activity class: **none in OCSF 1.10.0**. The `ai_operation` profile (`ai_agent`, `ai_model`, `ai_capability`, `ai_status`, `delegation`, `message_context`) reaches all three classes through their categories and is included.
- Output: `schemas/ocsf/1.10.0/` (`classes/*.json`, `objects.json`, `types.json`, `LICENSE`, `NOTICE`, `manifest.json` with per-file SHA-256). The wheel ships it as `cdos/schema/_ocsf/1.10.0/` (confirmed in `uv build` output).

## Validator (`src/cdos/schema/ocsf.py`)

`validate_event(event, *, class_name=None, max_depth=8) -> ValidationResult` (`errors`, `unmapped`, `conforms`, `fully_mapped`).

- Loads only from fixed packaged or checkout paths and verifies every manifest digest before use.
- Checks: class/category/type_uid consistency, required attributes (profile attributes only when the profile is declared in `metadata.profiles`), types, formats, ranges, enums, `at_least_one`/`just_one` constraints, nesting depth and a 10,000-value limit.
- Unknown attributes are reported in `unmapped`.
- Not inspected: contents of `unmapped`/`xattributes` and `json_t` values, plus sibling/deprecation semantics.

## Checks (UV_PYTHON=3.13.9 locally; CI pins 3.13.18)

| Command | Result |
| --- | --- |
| `uv run pytest tests/test_ocsf_schema.py tests/test_repository_artifacts.py` | 21 passed |
| `uv run pytest` | 64 passed, 16 skipped (PostgreSQL integration URLs not configured) |
| `uv run mypy src` | no issues, 23 files |
| `uv run ruff check .` | passed |
| `uv build` | sdist and wheel built; subset present in wheel |

`ruff format --check .` reports 3 files that also fail on `main` and are not touched here.
