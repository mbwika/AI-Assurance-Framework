"""Every MITRE ATLAS reference AIAF emits names the technique ATLAS 2026.12 gives that id.

The core pins one dated ATLAS release, 2026.12 (MITRE's data published
2026-12-23), and declares it in both mapping profiles. ATLAS publishes a
release most months and renames, splits and removes techniques between them,
so the pin is reviewed once a quarter: compare this table with the newest
release (``scripts/check_mitre_atlas_pin.py``), then move the pin, the declared
version and the table together, or keep the pin and move ``NEXT_REVIEW``. No
test or product code downloads ATLAS.

Moving from 5.6.0 (release 2026.04, the last legacy-format file) to 2026.12:
AML.T0010, AML.T0010.002, AML.T0018 and AML.T0020 were renamed; AML.T0057, LLM
Data Leakage, was removed (2026.10 moved it to AML.T0085.002); and AML.T0024
now means exfiltration through an inference API's responses only, its
membership-inference, inversion and model-extraction sub-techniques having
moved out. AIAF's model-extraction references therefore cite AML.T0005.001
(replicating a model from its outputs) and AML.T0144 (recovering its internals),
and membership inference cites AML.T0137.000.
"""

from __future__ import annotations

import re
from datetime import date
from pathlib import Path

from aiaf.architecture import __dict__ as _architecture_namespace
from aiaf.mapping.control_catalog import CONTROL_CATALOG
from aiaf.mapping.standards import (
    FINDING_MAPPINGS,
    REFERENCE_PROFILES,
    STANDARD_PROFILES,
    map_finding_to_controls,
)
from aiaf.mapping.threat_frameworks import (
    FRAMEWORK_MITRE_ATLAS,
    THREAT_FRAMEWORK_PROFILES,
    THREAT_FRAMEWORKS_VERSION,
)
from aiaf.registry.ai_threat_intel import _BUILTIN_THREATS, SOURCE_MITRE_ATLAS

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src" / "aiaf"

# The release the core pins, and when that pin is next reviewed.
ATLAS_RELEASE = "2026.12"
ATLAS_RELEASE_DATE = date(2026, 12, 23)
NEXT_REVIEW = date(2027, 3, 31)

# The names of every technique the core cites, copied from MITRE's own data
# for ATLAS 2026.12 (mitre-atlas/atlas-data, dist/v6/ATLAS-2026.12.yaml),
# written out here so a wrong label in the product cannot also be its oracle.
# A sub-technique holds its own name; its parent is in the table too, because
# ATLAS displays it as "Parent: Sub". An id not in this table fails the scan:
# add it with its 2026.12 name.
EXPECTED_2026_12 = {
    "AML.T0005": "Replicate AI Model Behavior",
    "AML.T0005.001": "Replicate Behavior from Model Outputs",
    "AML.T0010": "Supply Chain Compromise",
    "AML.T0010.002": "Data Repository",
    "AML.T0012": "Valid Accounts",
    "AML.T0015": "Evade AI Model",
    "AML.T0018": "Manipulate AI Model Artifact",
    "AML.T0020": "Training Data Poisoning",
    "AML.T0024": "Exfiltration via AI Inference API",
    "AML.T0031": "Erode AI Model Integrity",
    "AML.T0040": "AI Model Inference API Access",
    "AML.T0043": "Craft Adversarial Data",
    "AML.T0051": "LLM Prompt Injection",
    "AML.T0053": "AI Agent Tool Invocation",
    "AML.T0054": "LLM Jailbreak",
    "AML.T0070": "RAG Poisoning",
    "AML.T0081": "Modify AI Agent Configuration",
    "AML.T0085": "Data from AI Services",
    "AML.T0085.000": "RAG Databases",
    "AML.T0085.002": "Conversation Context and Memory",
    "AML.T0105": "Escape to Host",
    "AML.T0137": "Training Data Information from AI Models",
    "AML.T0137.000": "Infer Membership",
    "AML.T0144": "Recover AI Model Internals",
}

# Ids an earlier pinned release had that this one does not: none may be cited.
REMOVED_SINCE_5_6_0 = {"AML.T0057"}


def _label(technique_id: str) -> str:
    """How a sub-technique is written: 'Parent: Sub', as ATLAS displays it."""
    if technique_id.count(".") == 2:
        parent = technique_id.rsplit(".", 1)[0]
        return f"{EXPECTED_2026_12[parent]}: {EXPECTED_2026_12[technique_id]}"
    return EXPECTED_2026_12[technique_id]


CANONICAL_LABELS = {f"{tid} {_label(tid)}" for tid in EXPECTED_2026_12}

_ID = re.compile(r"\bAML\.T\d{4}(?:\.\d{3})?\b")
# An id followed by a space and a capitalised phrase: the phrase is its label.
_NAMED = re.compile(r"\b(AML\.T\d{4}(?:\.\d{3})?) ([A-Z][A-Za-z-]*(?:[ :] ?[A-Za-z-]+)*)")


def _scanned_files() -> list[Path]:
    files = sorted(p for p in SRC.rglob("*.py") if "__pycache__" not in p.parts)
    assert len(files) > 100, "the source scan found too few files to mean anything"
    docs = sorted(REPO.glob("*.md")) + sorted((REPO / "docs").rglob("*.md"))
    return files + docs


def _where(path: Path, text: str, offset: int) -> str:
    return f"{path.relative_to(REPO)}:{text.count(chr(10), 0, offset) + 1}"


def _cited(label: str) -> str:
    match = _ID.match(label)
    assert match, f"not an ATLAS reference: {label!r}"
    return match.group(0)


def test_the_declared_version_is_the_pinned_release_everywhere_it_is_declared() -> None:
    assert STANDARD_PROFILES["mitre_atlas"]["version"] == ATLAS_RELEASE
    assert THREAT_FRAMEWORK_PROFILES[FRAMEWORK_MITRE_ATLAS]["version"] == ATLAS_RELEASE


def test_the_pin_is_reviewed_within_a_quarter_of_its_release() -> None:
    """The review date belongs to the pin: moving one without the other fails.

    This never fails because the calendar moved; it fails when the pin and
    its review date are more than a quarter apart, or out of order.
    """
    assert f"{ATLAS_RELEASE_DATE:%Y.%m}" == ATLAS_RELEASE
    assert ATLAS_RELEASE_DATE < NEXT_REVIEW
    assert (NEXT_REVIEW - ATLAS_RELEASE_DATE).days <= 100


def test_no_removed_technique_is_cited() -> None:
    cited = []
    for path in _scanned_files():
        text = path.read_text(encoding="utf-8")
        for match in _ID.finditer(text):
            if match.group(0) in REMOVED_SINCE_5_6_0:
                cited.append(f"{_where(path, text, match.start())}: {match.group(0)}")
    assert cited == []
    assert REMOVED_SINCE_5_6_0.isdisjoint(EXPECTED_2026_12)


def test_every_atlas_id_in_the_source_and_docs_is_in_the_2026_12_table() -> None:
    unknown = []
    seen = set()
    for path in _scanned_files():
        text = path.read_text(encoding="utf-8")
        for match in _ID.finditer(text):
            seen.add(match.group(0))
            if match.group(0) not in EXPECTED_2026_12:
                unknown.append(f"{_where(path, text, match.start())}: {match.group(0)}")
    assert len(seen) >= 10, f"the scan found only {sorted(seen)}"
    assert unknown == []


def test_no_source_or_doc_names_an_atlas_id_with_another_name() -> None:
    """Code, comments, docstrings and Markdown: a label read by a person counts."""
    wrong = []
    checked = 0
    for path in _scanned_files():
        text = path.read_text(encoding="utf-8")
        for match in _NAMED.finditer(text):
            technique_id, words = match.groups()
            if technique_id not in EXPECTED_2026_12:
                continue  # reported by the test above
            checked += 1
            expected = _label(technique_id)
            if not words.startswith(expected):
                wrong.append(f"{_where(path, text, match.start())}: {technique_id} {words!r}, 2026.12 is {expected!r}")
    assert checked >= 40, f"only {checked} named references were checked"
    assert wrong == []


def test_reference_profiles_describe_techniques_by_their_2026_12_label() -> None:
    labels = set(REFERENCE_PROFILES["MITRE ATLAS"])
    assert labels, "the ATLAS reference profile is empty"
    assert labels - CANONICAL_LABELS == set()


def test_every_finding_mapping_and_control_cites_a_2026_12_reference() -> None:
    cited = [
        (finding_type, label)
        for finding_type, mapping in FINDING_MAPPINGS.items()
        for label in mapping.get("mitre_atlas", [])
    ] + [
        (control["id"], label)
        for control in CONTROL_CATALOG
        for label in control.get("standards", {}).get("MITRE ATLAS", [])
    ]
    assert len(cited) >= 30, f"only {len(cited)} ATLAS references were found"
    wrong = [
        pair for pair in cited
        if not (pair[1] in EXPECTED_2026_12 or pair[1] in CANONICAL_LABELS)
    ]
    assert wrong == []


def test_threat_intel_atlas_techniques_carry_their_2026_12_names() -> None:
    atlas = {t["technique_id"]: t for t in _BUILTIN_THREATS if t["technique_id"].startswith("AML.")}
    assert len(atlas) >= 7
    assert {tid: t["name"] for tid, t in atlas.items()} == {tid: _label(tid) for tid in atlas}
    for tid, threat in atlas.items():
        assert threat["mitre_atlas_id"] == tid
        assert threat["source"] == SOURCE_MITRE_ATLAS
    for threat in _BUILTIN_THREATS:
        if threat.get("mitre_atlas_id"):
            assert threat["mitre_atlas_id"] in EXPECTED_2026_12, threat["technique_id"]


def test_the_rag_technique_is_rag_poisoning_not_chaff_spam() -> None:
    """AML.T0046 is Spamming AI System with Chaff Data; the core meant RAG poisoning.

    No AIAF capability detects chaff spam, so the id is gone and the
    retrieval-index technique is AML.T0070, RAG Poisoning.
    """
    by_id = {t["technique_id"]: t for t in _BUILTIN_THREATS}
    assert "AML.T0046" not in by_id
    rag = by_id["AML.T0070"]
    assert rag["name"] == "RAG Poisoning"
    assert rag["owasp_llm_id"] == "LLM08"
    assert set(rag["capability_triggers"]) == {"retrieval", "rag"}
    for finding_type in ("system_level_redteam", "frontier_eval"):
        assert FINDING_MAPPINGS[finding_type]["mitre_atlas"] == ["AML.T0043", "AML.T0020", "AML.T0070"]


def test_mappings_whose_id_meant_something_else_carry_the_2026_12_technique() -> None:
    expected = {
        # The label was T0010's name; telemetry watches inference API use.
        "telemetry_anomaly": ["AML.T0040 AI Model Inference API Access"],
        # T0046 under T0043's name: keep the technique named, fix its id.
        "benchmark_contamination": ["AML.T0043 Craft Adversarial Data"],
        # Stale, over-privileged and orphaned identities are Valid Accounts,
        # not T0046 (chaff) or T0049 (Exploit Public-Facing Application).
        "nhi_registry": ["AML.T0012"],
        # Sandbox posture guards against code escaping its sandbox; T0046 and
        # T0047 (AI-Enabled Product or Service) were not that.
        "sandbox_posture": ["AML.T0105"],
        "poisoning_backdoor_detection": [
            "AML.T0018 Manipulate AI Model Artifact",
            "AML.T0020 Training Data Poisoning",
        ],
        # 2026.10 narrowed AML.T0024 to exfiltration through responses: model
        # extraction is replicating a model from its outputs, or recovering
        # its internals, and membership inference has its own technique.
        "model_extraction_risk": [
            "AML.T0005.001 Replicate AI Model Behavior: Replicate Behavior from Model Outputs",
            "AML.T0144 Recover AI Model Internals",
        ],
        "adversary_simulation": [
            "AML.T0043 Craft Adversarial Data",
            "AML.T0144 Recover AI Model Internals",
            "AML.T0137.000 Training Data Information from AI Models: Infer Membership",
        ],
        # AML.T0057 is gone; what leaks from a RAG system is what it retrieved.
        "rag_leakage": [
            "AML.T0024 Exfiltration via AI Inference API",
            "AML.T0085.000 Data from AI Services: RAG Databases",
        ],
        # Agent memory read back out is ATLAS's conversation context and memory.
        "memory_integrity": [
            "AML.T0020 Training Data Poisoning",
            "AML.T0085.002 Data from AI Services: Conversation Context and Memory",
        ],
        # Data leaking through responses is what AML.T0024 still means.
        "data_leakage": ["AML.T0024 Exfiltration via AI Inference API"],
    }
    assert {k: FINDING_MAPPINGS[k]["mitre_atlas"] for k in expected} == expected
    emitted = map_finding_to_controls({"type": "telemetry_anomaly"})
    assert emitted["mapping_version"] == "1.3"
    atlas = [c for c in emitted["controls"] if c["standard"] == "MITRE ATLAS"]
    assert atlas == [{
        "standard": "MITRE ATLAS",
        "version": ATLAS_RELEASE,
        "source_url": "https://atlas.mitre.org/",
        "controls": ["AML.T0040 AI Model Inference API Access"],
    }]
    assert THREAT_FRAMEWORKS_VERSION == "1.2"


def test_inference_api_access_is_unbounded_consumption_in_owasp() -> None:
    """Unauthorised inference-API access as a step to extraction is 2025 LLM10, not LLM03 Supply Chain."""
    threat = next(t for t in _BUILTIN_THREATS if t["technique_id"] == "AML.T0040")
    assert threat["owasp_llm_id"] == "LLM10"


def _architecture_atlas_refs() -> dict[str, str]:
    refs: dict[str, str] = {}

    def walk(node: object) -> None:
        if isinstance(node, dict):
            if "mitre_atlas_ref" in node and "module" in node:
                refs[f"{node.get('name')} [{node['module']}]"] = node["mitre_atlas_ref"]
            for value in node.values():
                walk(value)
        elif isinstance(node, (list, tuple)):
            for value in node:
                walk(value)

    for name, value in _architecture_namespace.items():
        if not name.startswith("__") and isinstance(value, (dict, list, tuple)):
            walk(value)
    return refs


def test_architecture_components_cite_the_technique_for_what_they_do() -> None:
    refs = _architecture_atlas_refs()
    nhi = [ref for component, ref in refs.items() if "nhi_registry" in component]
    assert nhi == ["AML.T0012 Valid Accounts"]
    # The threat-intel component cites the span of the catalogue it ships,
    # derived here so a technique added outside the span is caught.
    span = sorted(t["technique_id"] for t in _BUILTIN_THREATS if t["technique_id"].startswith("AML."))
    intel = [ref for component, ref in refs.items() if "ai_threat_intel" in component]
    assert intel == [f"{span[0]}\u2013{span[-1]}"]
    for component, ref in refs.items():
        for match in _NAMED.finditer(ref):
            assert f"{match.group(1)} {match.group(2)}" in CANONICAL_LABELS, (component, ref)


def test_model_extraction_cites_replication_and_internals_not_response_exfiltration() -> None:
    from aiaf.reporting.incident_package import (
        _CLASS_FRAMEWORK_REFS,
        INCIDENT_CLASS_MODEL_EXTRACTION,
    )

    assert _CLASS_FRAMEWORK_REFS[INCIDENT_CLASS_MODEL_EXTRACTION]["MITRE ATLAS"] == [
        "AML.T0005.001 Replicate AI Model Behavior: Replicate Behavior from Model Outputs",
        "AML.T0144 Recover AI Model Internals",
    ]
    by_id = {t["technique_id"]: t for t in _BUILTIN_THREATS}
    assert "AML.T0024" not in by_id
    extraction = by_id["AML.T0144"]
    assert extraction["name"] == "Recover AI Model Internals"
    assert extraction["owasp_llm_id"] == "LLM10"
    assert "training data" not in extraction["description"]
