import copy

from tools.detections import load_rules, validate_all, validate_rule


def test_all_repository_rules_are_valid():
    assert validate_all() == {}


def test_validator_catches_common_mistakes():
    _, rule = load_rules()[0]
    broken = copy.deepcopy(rule)
    broken["tactics"] = ["Credential Access"]
    broken["relevantTechniques"] = ["T1110.3"]
    broken["queryFrequency"], broken["queryPeriod"] = "1h", "30m"
    broken["entityMappings"][0]["fieldMappings"][0]["columnName"] = "ColumnThatDoesNotExist"
    del broken["severity"]

    errors = "\n".join(validate_rule(broken))
    assert "missing field 'severity'" in errors
    assert "unknown tactic 'Credential Access'" in errors
    assert "T1110.3" in errors
    assert "queryPeriod is shorter" in errors
    assert "ColumnThatDoesNotExist" in errors
