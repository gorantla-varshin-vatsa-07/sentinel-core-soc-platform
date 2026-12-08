#!/usr/bin/env python3
"""Render wazuh-rules/templates/*.tmpl with values from the environment / .env. No hardcoded config."""
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load_dotenv(path: Path):
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split(" #")[0].strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip("\"'"))


def main():
    load_dotenv(ROOT / ".env")
    load_dotenv(ROOT / ".env.example")  # defaults for anything unset
    out = ROOT / "wazuh-rules"
    for tmpl in (out / "templates").glob("*.tmpl"):
        # only ${UPPER_CASE} is substituted, so Wazuh's own $(srcip) placeholders survive
        def sub(m):
            if m.group(1) not in os.environ:
                sys.exit(f"missing env var {m.group(1)} for {tmpl.name}")
            return os.environ[m.group(1)]
        text = re.sub(r"\$\{([A-Z0-9_]+)\}", sub, tmpl.read_text(encoding="utf-8"))
        target = out / tmpl.name.removesuffix(".tmpl")
        target.write_text(text, encoding="utf-8")
        print(f"rendered {target.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
