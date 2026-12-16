# Vendored OSCAL assessment-results JSON schema

- File: `oscal_assessment-results_schema-1.2.3.json` (unmodified copy, 152,214 bytes)
- Model: OSCAL 1.2.3, the model version of the pinned oscal-content v1.6.0 catalogs
- Origin: release asset `oscal_assessment-results_schema.json` of
  https://github.com/usnistgov/OSCAL/releases/tag/v1.2.3 (tag object
  `a504f40be661d4c1758e753643b0164978a9c2f1`, published 2026-08-07)
- SHA-256: `4034e2032332dbf597e59e0646ec16c2c31df992962490371e91f47b219ff42c` (matches the
  digest GitHub reports for the release asset; retrieved 2026-12-16)
- License: usnistgov/OSCAL `LICENSE.md` at v1.2.3. A work of the United States government, in the
  public domain within the United States and dedicated worldwide under CC0 1.0. NIST asks for
  acknowledgment: the schema is provided by the National Institute of Standards and Technology.
  No endorsement by NIST is implied.
- Use: test-only validation of the CDOS OSCAL export (`tests/oscal_schema.py`). It is not shipped
  in the wheel. The file is unchanged; at load time the tests translate the one Unicode-property
  regex (`TokenDatatype`, `\p{L}` / `\p{N}`), which Python `re` cannot compile, to an equivalent
  `re` expression. That translation is recorded in the ENG-039 evidence record.
