"""Write (or with --check, verify) docs/api/openapi-v1.json from the application (ENG-023a)."""

import argparse
import sys
from pathlib import Path

from cdos.api.openapi import render_openapi

TARGET = Path(__file__).resolve().parent.parent / "docs" / "api" / "openapi-v1.json"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the committed file differs")
    args = parser.parse_args()
    rendered = render_openapi()
    if args.check:
        current = TARGET.read_text(encoding="utf-8") if TARGET.exists() else ""
        if current != rendered:
            print("docs/api/openapi-v1.json is out of date; run scripts/export_openapi.py")
            return 1
        return 0
    TARGET.write_text(rendered, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
