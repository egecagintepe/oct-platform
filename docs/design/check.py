"""Reject visual constants in feature code and unregistered style sheets."""

import re
from pathlib import Path

root = Path(__file__).resolve().parents[2] / "web" / "src"
errors = []
for path in root.rglob("*"):
    if path.suffix == ".css" and path.relative_to(root).as_posix() not in {
        "theme/global.css",
        "theme/tokens.css",
    }:
        errors.append(str(path))
    if path.suffix in {".tsx", ".ts", ".css"} and path.name != "tokens.css":
        for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if re.search(r"\bstyle\s*=|#[a-fA-F0-9]{3,8}\b|\b(?:rgba?|hsla?)\(", line):
                errors.append(f"{path}:{line_no}")
if errors:
    raise SystemExit("Move styling to the design system\n" + "\n".join(errors))
print("Design boundaries passed")
