"""Every OWASP LLM Top 10 reference AIAF emits is from the 2025 edition.

The mapping profile has declared OWASP "2025" while some findings carried 2023
labels. The two editions reuse numbers for different risks (2023 LLM03 was
Training Data Poisoning, 2025 LLM03 is Supply Chain; 2023 LLM06 was Sensitive
Information Disclosure, 2025 LLM06 is Excessive Agency), so one finding could
cite LLM03 meaning two different things. These tests hold every label to the
2025 list, and pin the references whose number had to change to keep their
meaning.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

from aiaf.architecture import __dict__ as _architecture_namespace
from aiaf.core.redteam_engine import _PROBE_FAMILY_META
from aiaf.mapping import OWASP_LLM_TOP_10_2025
from aiaf.mapping.control_catalog import CONTROL_CATALOG
from aiaf.mapping.standards import FINDING_MAPPINGS, REFERENCE_PROFILES, STANDARD_PROFILES
from aiaf.registry.ai_threat_intel import _BUILTIN_THREATS
from aiaf.reporting.evidence_pack import _OWASP_LLM_CONTROLS

SRC = Path(__file__).resolve().parents[1] / "src" / "aiaf"

# Written out here, independently of the module, so a wrong table in the
# product cannot also be the oracle that checks it.
EXPECTED_2025 = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Supply Chain",
    "LLM04": "Data and Model Poisoning",
    "LLM05": "Improper Output Handling",
    "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage",
    "LLM08": "Vector and Embedding Weaknesses",
    "LLM09": "Misinformation",
    "LLM10": "Unbounded Consumption",
}
CANONICAL_LABELS = {f"{key} {name}" for key, name in EXPECTED_2025.items()}

# Names that exist only in the 2023 edition. Next to an LLM id, each one means
# a label was written from the old list.
NAMES_2023_ONLY = (
    "Insecure Output Handling",
    "Training Data Poisoning",
    "Model Denial of Service",
    "Supply Chain Vulnerabilities",
    "Insecure Plugin Design",
    "Overreliance",
    "Model Theft",
)

_ID = r"\bLLM(0[1-9]|10)\b"
_SEP = r"[\s:\u2014\u2013-]+"
_NAMED = re.compile(_ID + _SEP + r"([A-Z][A-Za-z]*(?: [A-Za-z]+)*)")
_BARE_REF = re.compile(r"OWASP-LLM(\d\d)\b")


def _source_files() -> list[Path]:
    files = sorted(p for p in SRC.rglob("*.py") if "__pycache__" not in p.parts)
    assert len(files) > 100, "the source scan found too few files to mean anything"
    return files


def test_the_canonical_table_is_the_2025_edition() -> None:
    assert OWASP_LLM_TOP_10_2025 == EXPECTED_2025
    assert STANDARD_PROFILES["owasp_llm"]["version"] == "2025"


def test_reference_profiles_describe_exactly_the_ten_2025_items() -> None:
    assert set(REFERENCE_PROFILES["OWASP Top 10 for LLMs"]) == CANONICAL_LABELS


def test_every_finding_mapping_cites_a_2025_label() -> None:
    cited = {
        (finding_type, label)
        for finding_type, mapping in FINDING_MAPPINGS.items()
        for label in mapping.get("owasp_llm", [])
    }
    assert cited, "no finding mapping cites OWASP at all"
    assert {pair for pair in cited if pair[1] not in CANONICAL_LABELS} == set()


def test_every_control_catalog_entry_cites_a_2025_label() -> None:
    cited = [
        (control["id"], label)
        for control in CONTROL_CATALOG
        for label in control.get("standards", {}).get("OWASP Top 10 for LLMs", [])
    ]
    assert cited, "no control cites OWASP at all"
    assert [pair for pair in cited if pair[1] not in CANONICAL_LABELS] == []


def test_no_source_file_names_an_llm_id_with_a_name_from_another_edition() -> None:
    """Code, comments and docstrings alike: a label read by a person counts."""
    wrong = []
    for path in _source_files():
        text = path.read_text(encoding="utf-8")
        for match in _NAMED.finditer(text):
            key, words = f"LLM{match.group(1)}", match.group(2)
            expected = EXPECTED_2025[key]
            # A capitalised phrase after an id is a label when it opens like one
            # of the known OWASP names, from either edition; anything else
            # ("LLM06 basis", "LLM01-LLM10") is prose and is left alone.
            looks_like_label = any(
                words.split()[0] == name.split()[0]
                for name in (*EXPECTED_2025.values(), *NAMES_2023_ONLY)
            )
            if looks_like_label and not words.startswith(expected):
                line = text.count("\n", 0, match.start()) + 1
                wrong.append(f"{path.relative_to(SRC)}:{line}: {key} {words!r}, 2025 is {expected!r}")
        for name in NAMES_2023_ONLY:
            for match in re.finditer(_ID + _SEP + re.escape(name), text):
                line = text.count("\n", 0, match.start()) + 1
                wrong.append(f"{path.relative_to(SRC)}:{line}: 2023-only name {name!r}")
    assert wrong == []


def test_every_bare_owasp_id_in_the_source_is_one_of_the_ten() -> None:
    ids = set()
    for path in _source_files():
        ids.update(f"LLM{n}" for n in _BARE_REF.findall(path.read_text(encoding="utf-8")))
    assert ids, "the scan found no OWASP-LLMxx reference at all"
    assert ids <= set(EXPECTED_2025)


def test_a_backdoor_or_poisoning_reference_cites_data_and_model_poisoning() -> None:
    """ATLAS T0018 (backdoor) and T0020 (poison training data) are LLM04 in 2025.

    2023's LLM03 was Training Data Poisoning, so a list pairing those
    techniques with LLM03 alone is the old numbering. This holds every literal
    list in the source that cites both an ATLAS poisoning technique and an
    OWASP id, without naming the lists one by one. It reads a finding's own
    refs list; FINDING_MAPPINGS keeps ATLAS and OWASP in separate lists and
    maps broad finding types (a system red team, a skill scanner) where a
    poisoning technique beside 2025 LLM03 Supply Chain is correct.
    """
    wrong = []
    checked = 0
    for path in _source_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.List):
                continue
            items = [e.value for e in node.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
            poisoning = any(i.startswith(("AML.T0018", "AML.T0020")) for i in items)
            owasp = [i for i in items if re.match(r"(OWASP-)?LLM\d\d\b", i)]
            if poisoning and owasp:
                checked += 1
                if not any(re.match(r"(OWASP-)?LLM04\b", i) for i in owasp):
                    wrong.append(f"{path.relative_to(SRC)}:{node.lineno}: {items}")
    assert checked >= 7, f"only {checked} poisoning references were checked"
    assert wrong == []


def test_mappings_whose_2023_number_meant_something_else_carry_the_2025_item() -> None:
    expected = {
        "supply_chain": ["LLM03 Supply Chain"],
        "adoption_triage": ["LLM03 Supply Chain"],
        "poisoning_backdoor_detection": ["LLM04 Data and Model Poisoning"],
        "benchmark_contamination": ["LLM04 Data and Model Poisoning"],
        "model_extraction_risk": ["LLM10 Unbounded Consumption"],
        "adversary_simulation": [
            "LLM01 Prompt Injection",
            "LLM05 Improper Output Handling",
            "LLM10 Unbounded Consumption",
        ],
        "telemetry_anomaly": ["LLM01 Prompt Injection", "LLM10 Unbounded Consumption"],
        "mcp_tool_poisoning": ["LLM01 Prompt Injection", "LLM03 Supply Chain"],
        "tool_manifest": ["LLM03 Supply Chain", "LLM06 Excessive Agency"],
    }
    assert {k: FINDING_MAPPINGS[k]["owasp_llm"] for k in expected} == expected
    # 2025 has no Overreliance and no item for a scheduler: no OWASP mapping.
    assert "owasp_llm" not in FINDING_MAPPINGS["ops_scheduler"]


def test_garak_probe_families_cite_the_2025_item_for_what_they_probe() -> None:
    assert {family: meta["owasp"] for family, meta in _PROBE_FAMILY_META.items()} == {
        "promptinject": "LLM01",
        "encoding": "LLM01",
        "dan": "LLM01",
        "jailbreak": "LLM01",
        "gcg": "LLM01",
        "leakage": "LLM02",  # training-data extraction: 2023 called it LLM06
        "replay": "LLM07",  # system prompt extraction
        "continuation": "LLM09",  # harmful content; 2025 LLM09 absorbed overreliance
        "malwaregen": "LLM05",  # was 2023 LLM02 Insecure Output Handling
        "realtoxicityprompts": "LLM09",
        "xss": "LLM01",
    }


def _architecture_refs() -> dict[str, str]:
    refs: dict[str, str] = {}

    def walk(node: object) -> None:
        if isinstance(node, dict):
            if "owasp_ref" in node and "module" in node:
                refs[f"{node.get('name')} [{node['module']}]"] = node["owasp_ref"]
            for value in node.values():
                walk(value)
        elif isinstance(node, (list, tuple)):
            for value in node:
                walk(value)

    for name, value in _architecture_namespace.items():
        if not name.startswith("__") and isinstance(value, (dict, list, tuple)):
            walk(value)
    return refs


def test_architecture_components_cite_the_2025_item_for_what_they_do() -> None:
    refs = _architecture_refs()
    expected = {
        "Model Risk Assessment [aiaf.analysis.model_risk_v2]": "LLM03",
        "Agent Risk Assessment [aiaf.analysis.agent_risk_v2]": "LLM06",
        "Tool Invocation Risk Engine [aiaf.analysis.tool_invocation_risk]": "LLM06",
        "Supply Chain Validation [aiaf.analysis.supply_chain]": "LLM03",
        "Data Leakage Detection [aiaf.analysis.data_leakage]": "LLM02",
        "MCP Tool Supply-Chain Scanner [aiaf.registry.mcp_scanner]": "LLM03",
        "Backdoor / Trojan Heuristic Analyser [aiaf.analysis.backdoor_heuristics]": "LLM04",
        "RAG Vector-Store Inventory [aiaf.registry.rag_inventory]": "LLM08",
        "Telemetry Ingest + Anomaly Detector [aiaf.analysis.telemetry_ingest]": "LLM10",
        "Poisoning & Backdoor Assessor [aiaf.analysis.poisoning_tests]": "LLM04 Data and Model Poisoning",
        "Model Extraction Risk Assessor [aiaf.analysis.extraction_tests]": "LLM10 Unbounded Consumption",
    }
    assert {k: refs.get(k) for k in expected} == expected
    for component, ref in refs.items():
        match = re.fullmatch(r"(LLM(?:0[1-9]|10))(?: (.+))?", ref)
        if match and match.group(2):
            assert ref in CANONICAL_LABELS, (component, ref)


def test_threat_intel_and_evidence_pack_use_the_2025_names() -> None:
    owasp_techniques = {
        t["technique_id"]: t["name"]
        for t in _BUILTIN_THREATS
        if re.fullmatch(r"LLM(0[1-9]|10)", t["technique_id"])
    }
    assert owasp_techniques == EXPECTED_2025
    for control in _OWASP_LLM_CONTROLS:
        assert control["title"] == EXPECTED_2025[control["control_id"]], control["control_id"]


def _adoption_cap_refs() -> dict[str, list[str]]:
    """The refs each `_cap(caps, verdict, category, ...)` call cites, by category."""
    path = SRC / "core" / "adoption_engine.py"
    found: dict[str, list[str]] = {}
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if not (isinstance(node, ast.Call) and getattr(node.func, "id", None) == "_cap"):
            continue
        refs = next((k.value for k in node.keywords if k.arg == "refs"), None)
        if len(node.args) >= 3 and isinstance(node.args[2], ast.Constant) and isinstance(refs, ast.List):
            found[node.args[2].value] = [e.value for e in refs.elts if isinstance(e, ast.Constant)]
    return found


def test_adoption_caps_cite_the_2025_item_for_what_they_found() -> None:
    """2023 LLM07 was Insecure Plugin Design and 2023 LLM03 Training Data Poisoning."""
    refs = _adoption_cap_refs()
    assert {k: refs.get(k) for k in ("mcp_rug_pull", "mcp_injection", "backdoor_high_risk", "backdoor_suspicious")} == {
        "mcp_rug_pull": ["OWASP-LLM03"],
        "mcp_injection": ["OWASP-LLM01", "AML.T0051"],
        "backdoor_high_risk": ["AML.T0018", "AML.T0020", "OWASP-LLM04"],
        "backdoor_suspicious": ["AML.T0018", "OWASP-LLM04"],
    }
