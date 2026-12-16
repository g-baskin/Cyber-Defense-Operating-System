# G0-06 ATT&CK artifact pin and ENG-020 knowledge import

**Executed 2026-12-15 UTC | Branch `feature/attack-knowledge-import` | Result: tested pass for the pinned, minimized ATT&CK Enterprise knowledge subset and its loader.**

Traceability: G0-06, ENG-020 (ATT&CK import portion only), KNOW-001/V12, DET-001 input to
V13/ENG-022, REG-10/REG-11, S10. Maintainer G1-G3 synthetic scope authorization recorded
2026-12-15. This is not independent review or acceptance, not OCSF metadata import (the other
ENG-020 portion) and not detection-applicability assessment.

## Pinned artifact

| Field | Value |
| --- | --- |
| Release | Enterprise ATT&CK 20.1 (latest stable release; GitHub release published 2026-11-05) |
| Repository / tag | `https://github.com/mitre-attack/attack-stix-data`, tag `v20.1` (annotated tag object `fe094cfc533102f8eed3acefd89bb38a96fdf2c1`) |
| Commit | `f59b03ecf828579d5f9e93683ce25b7e2e5fd9d7` |
| File URL | `https://raw.githubusercontent.com/mitre-attack/attack-stix-data/f59b03ecf828579d5f9e93683ce25b7e2e5fd9d7/enterprise-attack/enterprise-attack-20.1.json` |
| SHA-256 / size | `539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5` / 55,277,605 bytes (git blob `4acfc94abd56693ca590ccab493c087deaa7cfb5`, matching the GitHub contents API at the tag) |
| Format | STIX 2.1 bundle, ATT&CK spec 3.3.0, collection modified `2026-11-05T15:11:27.678Z` (matches `index.json`) |
| Retrieved | 2026-12-15 |
| Terms | [MITRE ATT&CK Terms of Use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/) and repository `LICENSE.txt` (GitHub reports `NOASSERTION`; not an SPDX license) |

Required notice, reproduced in the packaged `NOTICE` and the data file's `attribution` block:
"© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of
The MITRE Corporation." plus the MITRE license paragraph.

## Data-requirement model

Release 20.1 uses the detection-strategy model: `x-mitre-detection-strategy` objects link to
techniques through `detects` relationships and to `x-mitre-analytic` objects; analytics carry
`x_mitre_log_source_references` to `x-mitre-data-component` objects, which list log sources. The
38 `x-mitre-data-source` objects are legacy and were not imported. The import keeps IDs, names,
tactics, platforms, revoked/deprecated flags, parent and revoked-by IDs, analytic platforms,
log-source names/channels and ATT&CK URLs. Descriptions, citations, contributors, mutable-element
text, groups, software, campaigns and mitigations are omitted.

## Commands and results

```
mktemp -d /tmp/attack-dl.XXXXXX                     # fresh empty directory, deleted afterwards
curl -fsSL -o enterprise-attack-20.1.json <pinned file URL>
shasum -a 256 enterprise-attack-20.1.json           # 539a843a…10b5
UV_PYTHON=3.13.9 uv sync --locked --all-groups
uv run python -I scripts/attack_import.py <bundle> --retrieved 2026-12-15
```

The importer refuses the bundle unless size and SHA-256 match the pin, parses it as JSON data only
and rejects inconsistent IDs, unknown tactics, sub-technique parent mismatches, dangling analytic
or data-component references and oversized text. A second run into a temporary directory produced
byte-identical output.

| Output | Value |
| --- | --- |
| `enterprise-20.1.json` | SHA-256 `1a211bce953fd5b5fdaa224901237dd599cd3d1d333a93a304e7069a084e332d`, 1,996,323 bytes |
| `enterprise-20.1.manifest.json` | SHA-256 `ec795859ea3da5d968527721327879e9daebcd96418ce6848332cd0510ca1b7a` |
| Tactics | 15 (20.1 includes `stealth` TA0005 and `defense-impairment` TA0112) |
| Current techniques / sub-techniques | 227 / 479 |
| Revoked or deprecated techniques retained as history | 161 |
| Detection strategies / analytics / data components | 708 / 1,773 / 109 |
| Current techniques with no detection strategy | 0 |

Checks run in the worktree with uv-managed CPython 3.13.9 (CI pins 3.13.18): `uv run ruff check .`
passed; `uv run mypy src` passed; `uv run pytest tests/test_attack_knowledge.py` 16 passed;
full `uv run pytest` 62 passed, 16 skipped (all skips are PostgreSQL integration tests: no
database URLs configured locally, so they are not counted as passing). `tests/test_attack_knowledge.py` covers digest/tamper verification, count ranges, T1059 and its
sub-techniques, tactic membership, revoked/deprecated exclusion, stable unknown-ID errors,
non-empty telemetry requirements for T1059.001 and immutability. `uv build` includes the JSON,
manifest and NOTICE in both wheel and sdist.

## Licensing

The ATT&CK subset is distributed under the MITRE ATT&CK Terms of Use, not the CDOS Apache-2.0
license. The packaged `NOTICE` carries MITRE's copyright designation and license text, as the
terms require for any copy. The maintainer authorized this import on 2026-12-15 as part of the G3
synthetic scope. A formal redistribution review remains an open item.

## Limitations

- Telemetry requirements are what ATT&CK documents as useful log sources. They are not evidence
  that any source is collected, configured or that a detection works (DET-001, ENG-022).
- The ATT&CK files are distributed under MITRE's terms, not Apache-2.0. Any copy must keep the
  NOTICE. Trademark use must follow MITRE guidance. The formal redistribution review and
  independent review remain open.
- Updating the release requires a new pin, re-download, digest record and regenerated subset.
