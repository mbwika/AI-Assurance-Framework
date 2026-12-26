"""Compare the core's pinned MITRE ATLAS table with an ATLAS release file.

The quarterly review of the ATLAS pin. It reads a release file you have
already downloaded; it never fetches anything itself, and no test runs it.

    # newest release: https://github.com/mitre-atlas/atlas-data/tree/main/dist/v6
    python scripts/check_mitre_atlas_pin.py path/to/ATLAS-<release>.yaml

It reports the file's release beside the pinned one, and every id in
tests/test_mitre_atlas_2026_12_labels.py's table that the file names
differently or no longer has. Exit 0 when the table matches the file, 1 when
it does not, 2 when the file cannot be read. Needs PyYAML (pip install pyyaml).

When the table no longer matches a newer release, move the pin: copy the new
names into the table, remap any id that was removed or narrowed by what the
code means by it (MITRE's CHANGELOG.md says where each one moved), set the
declared version in aiaf.mapping.standards and aiaf.mapping.threat_frameworks,
and set ATLAS_RELEASE, ATLAS_RELEASE_DATE and NEXT_REVIEW. When it still
matches, keep the pin and move NEXT_REVIEW on by a quarter.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

TABLE_FILE = Path(__file__).resolve().parents[1] / "tests" / "test_mitre_atlas_2026_12_labels.py"


def _pinned() -> tuple[str, dict[str, str]]:
    """Read the pin and the table from the test module without importing it."""
    tree = ast.parse(TABLE_FILE.read_text(encoding="utf-8"))
    values: dict[str, object] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            if name in {"ATLAS_RELEASE", "EXPECTED_2026_12"}:
                values[name] = ast.literal_eval(node.value)
    return str(values["ATLAS_RELEASE"]), dict(values["EXPECTED_2026_12"])  # type: ignore[arg-type]


def _release(path: Path) -> tuple[str, dict[str, str]]:
    try:
        import yaml
    except ModuleNotFoundError:
        sys.exit("PyYAML is needed to read an ATLAS release file: pip install pyyaml")
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        print(f"cannot read {path}: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(2)
    version = str((data.get("collection") or {}).get("version") or data.get("version") or "unknown")
    names: dict[str, str] = {}

    def walk(node: object) -> None:
        if isinstance(node, dict):
            technique_id = node.get("id")
            if isinstance(technique_id, str) and technique_id.startswith("AML.T") and "name" in node:
                names.setdefault(technique_id, str(node["name"]))
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(data)
    if not names:
        print(f"{path} holds no ATLAS techniques", file=sys.stderr)
        sys.exit(2)
    return version, names


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    pinned_release, table = _pinned()
    release, names = _release(Path(argv[1]))
    print(f"pinned release: {pinned_release}; file's release: {release}; {len(table)} ids checked")
    differences = 0
    for technique_id, expected in sorted(table.items()):
        actual = names.get(technique_id)
        if actual is None:
            print(f"  {technique_id}: '{expected}' is not in {release}")
            differences += 1
        elif actual != expected:
            print(f"  {technique_id}: '{expected}' is named '{actual}' in {release}")
            differences += 1
    print("table matches the file" if differences == 0 else f"{differences} ids differ")
    return 0 if differences == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
