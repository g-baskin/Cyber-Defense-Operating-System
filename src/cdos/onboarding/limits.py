"""ENG-018 sample-onboarding bounds (V03, S09a).

Byte, line and field ceilings reuse the ENG-006 P1 contract ceilings. Line length, nesting depth,
field-name length, distinct-field and scoring values are ENG-018 contract choices, not measured
capacity or SLA values.
"""

from __future__ import annotations

from cdos.connectors.limits import P1_MAX_FIELDS, P1_MAX_RESULT_BYTES, P1_MAX_SAMPLE_ROWS

CLASSIFIER_VERSION = "cdos-format-classifier-v1"

MAX_SAMPLE_BYTES = P1_MAX_RESULT_BYTES  # 2 MiB
MAX_LINES = P1_MAX_SAMPLE_ROWS  # 1,000 physical lines
MAX_FIELDS_PER_RECORD = P1_MAX_FIELDS  # 50 distinct field paths in one record
MAX_LINE_LENGTH = 8_192  # characters per physical line
MAX_NESTING_DEPTH = 8  # JSON object/array nesting
MAX_FIELD_NAME_LENGTH = 128
MAX_DISTINCT_FIELDS = 200  # distinct field paths across one candidate's records
MAX_REASON_LENGTH = 500

CLASSIFY_THRESHOLD = 0.8  # minimum conforming share for a proposal
AMBIGUITY_MARGIN = 0.2  # top two candidates closer than this are ambiguous
