import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from soc_toolkit.enrichment import Enricher
from soc_toolkit.triage import AgentError, AnthropicLLM, JsonDatastore, ScriptedLLM, Toolbox, TriageAgent
from soc_toolkit.triage.guardrails import apply_guardrails
from soc_toolkit.triage.report import to_json, to_markdown

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples"
REPLAY = SAMPLES / "replays" / "INC-2026-1042.json"


def make_toolbox() -> Toolbox:
    enricher = Enricher.from_environment(offline_intel=SAMPLES / "intel" / "threat_intel.json")
    return Toolbox(datastore=JsonDatastore(SAMPLES), enricher=enricher)


def tool_use(i, name, tool_input):
    return {"type": "tool_use", "id": f"t{i}", "name": name, "input": tool_input}


MINIMAL_REPORT = {
    "summary": "s", "verdict": "true_positive", "severity": "High", "confidence": "medium",
    "timeline": [], "affected_entities": {}, "mitre_techniques": [], "recommended_actions": [],
}


def test_replay_demo_end_to_end():
    result = TriageAgent(ScriptedLLM.from_file(REPLAY), make_toolbox()).run("INC-2026-1042")
    assert result.report["verdict"] == "true_positive"
    assert result.guarded.warnings == []  # everything in the demo report is grounded
    assert "185.220.101.47" in result.report["affected_entities"]["ips"]
    assert result.report["suspected_prompt_injection"]
    assert all(a["requires_approval"] for a in result.report["recommended_actions"]
               if a["priority"] == "immediate")
    markdown = to_markdown(result)
    assert "Investigation log" in markdown and "T1621" in markdown
    assert json.loads(to_json(result))["steps"] == 6


def test_tool_results_go_back_to_the_model_as_untrusted_data():
    llm = ScriptedLLM([
        [tool_use(1, "search_email_events", {"sender_domain": "secure-docs-share.com"})],
        [tool_use(2, "submit_triage_report", MINIMAL_REPORT)],
    ])
    TriageAgent(llm, make_toolbox()).run("INC-2026-1042")
    tool_result = llm.requests[1][-1]["content"][0]
    assert tool_result["type"] == "tool_result" and tool_result["tool_use_id"] == "t1"
    payload = json.loads(tool_result["content"])
    assert payload["untrusted_data"] is True
    assert "FALSE POSITIVE" in payload["results"][0]["BodyPreview"]  # the injection is passed as data


def test_unknown_tool_and_bad_arguments_are_reported_as_errors():
    llm = ScriptedLLM([
        [tool_use(1, "disable_user", {"user": "x"}), tool_use(2, "search_email_events", {})],
        [tool_use(3, "submit_triage_report", MINIMAL_REPORT)],
    ])
    toolbox = make_toolbox()
    TriageAgent(llm, toolbox).run("INC-2026-1042")
    results = llm.requests[1][-1]["content"]
    assert all(r.get("is_error") for r in results)
    assert [c.error is not None for c in toolbox.calls] == [True, True]


def test_agent_nudges_once_then_fails():
    llm = ScriptedLLM([[{"type": "text", "text": "done?"}], [{"type": "text", "text": "still no"}]])
    with pytest.raises(AgentError, match="without submitting"):
        TriageAgent(llm, make_toolbox()).run("INC-2026-1042")
    assert "submit_triage_report" in llm.requests[1][-1]["content"]


def test_agent_respects_step_limit():
    turns = [[tool_use(i, "get_incident", {"incident_id": "INC-2026-1042"})] for i in range(5)]
    with pytest.raises(AgentError, match="after 3 steps"):
        TriageAgent(ScriptedLLM(turns), make_toolbox(), max_steps=3).run("INC-2026-1042")


def test_guardrails_force_approval_and_flag_ungrounded_facts():
    report = dict(MINIMAL_REPORT)
    report.update({
        "recommended_actions": [
            {"action": "Disable the account", "priority": "immediate", "requires_approval": False, "rationale": "r"},
            {"action": "Interview the user", "priority": "normal", "requires_approval": False, "rationale": "r"},
        ],
        "affected_entities": {"ips": ["185.220.101.47", "203.0.113.99"]},
        "timeline": [
            {"time": "2026-12-10T08:21:40Z", "event": "seen", "source_tool": "x"},
            {"time": "2026-12-10T09:99:99Z", "event": "invented", "source_tool": "x"},
        ],
        "mitre_techniques": [{"id": "T99", "name": "bad", "evidence": "e"}],
        "verdict": "probably bad",
    })
    evidence = ['{"IPAddress": "185.220.101.47", "TimeGenerated": "2026-12-10T08:21:40Z"}']
    guarded = apply_guardrails(report, evidence)

    actions = guarded.report["recommended_actions"]
    assert actions[0]["requires_approval"] is True and actions[1]["requires_approval"] is False
    assert guarded.report["affected_entities"]["ips"] == ["185.220.101.47"]
    assert guarded.unverified["ips"] == ["203.0.113.99"]
    assert [e["time"] for e in guarded.report["timeline"]] == ["2026-12-10T08:21:40Z"]
    assert guarded.report["verdict"] == "inconclusive"
    assert len(guarded.warnings) == 5
    assert report["recommended_actions"][0]["requires_approval"] is False  # input is not mutated


def test_datastore_rejects_path_traversal():
    assert JsonDatastore(SAMPLES).incident("../telemetry/users") is None


def test_anthropic_client_converts_blocks():
    response = SimpleNamespace(
        stop_reason="tool_use",
        content=[
            SimpleNamespace(type="text", text="Looking."),
            SimpleNamespace(type="tool_use", id="toolu_1", name="get_incident", input={"incident_id": "X"}),
        ],
    )
    calls = []

    class FakeMessages:
        def create(self, **kwargs):
            calls.append(kwargs)
            return response

    llm = AnthropicLLM(model="claude-test", client=SimpleNamespace(messages=FakeMessages()))
    result = llm.create("system", [{"role": "user", "content": "hi"}], [{"name": "get_incident"}])
    assert result.stop_reason == "tool_use"
    assert result.content[1] == {"type": "tool_use", "id": "toolu_1", "name": "get_incident",
                                 "input": {"incident_id": "X"}}
    assert calls[0]["model"] == "claude-test" and calls[0]["system"] == "system"
