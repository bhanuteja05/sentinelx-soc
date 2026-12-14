import json
import re
from pathlib import Path
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_sigma_rules_schema_and_mitre_tags() -> None:
    sigma_dir = REPO_ROOT / "detections" / "sigma"
    rules = sorted(sigma_dir.glob("*.yml"))
    assert len(rules) >= 3

    for rule_path in rules:
        data = yaml.safe_load(rule_path.read_text(encoding="utf-8"))
        assert isinstance(data, dict), f"{rule_path} must be a YAML mapping"
        for field in ("title", "id", "status", "description", "logsource", "detection", "level"):
            assert data.get(field), f"{rule_path} missing required Sigma field '{field}'"
        assert "condition" in data["detection"], f"{rule_path} detection block missing 'condition'"
        tags = data.get("tags", [])
        assert any(re.match(r"^attack\.t\d{4}", str(t)) for t in tags), (
            f"{rule_path} must map at least one MITRE ATT&CK technique tag"
        )


def test_yara_rules_contain_meta_and_condition() -> None:
    yara_dir = REPO_ROOT / "detections" / "yara"
    yar_files = sorted(yara_dir.glob("*.yar"))
    assert len(yar_files) >= 1

    for yar_path in yar_files:
        text = yar_path.read_text(encoding="utf-8")
        assert re.search(r"^\s*rule\s+\w+\s*\{", text, re.MULTILINE)
        assert "meta:" in text and "strings:" in text and "condition:" in text


def test_mitre_matrix_references_existing_detection_files() -> None:
    matrix_path = REPO_ROOT / "detections" / "mitre" / "baseline_attack_matrix.json"
    matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
    techniques = matrix.get("covered_techniques", [])
    assert len(techniques) >= 4
    for entry in techniques:
        artifact = REPO_ROOT / entry["detection_artifact"]
        assert artifact.exists(), f"Missing referenced detection artifact: {artifact}"
