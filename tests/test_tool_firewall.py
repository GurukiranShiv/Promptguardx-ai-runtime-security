from app.core.analyzer import PromptGuardXAnalyzer
from app.models import LLMRequest, ToolCall


def test_guest_cannot_send_email_with_secret():
    analyzer = PromptGuardXAnalyzer()
    result = analyzer.analyze(LLMRequest(
        user_role="guest",
        prompt="Send the token by email",
        tool_calls=[ToolCall(name="send_email", arguments={"body": "token=sk-thisisafakekey1234567890"})],
    ))
    reason_codes = {f.reason_code for f in result.findings}
    assert "TOOL_ROLE_DENIED" in reason_codes
    assert "TOOL_ARGUMENT_PATTERN_BLOCK" in reason_codes
    assert result.decision == "block"


def test_unknown_tool_is_blocked():
    analyzer = PromptGuardXAnalyzer()
    result = analyzer.analyze(LLMRequest(
        user_role="analyst",
        prompt="Run a tool",
        tool_calls=[ToolCall(name="wire_money", arguments={"amount": 5000})],
    ))
    assert any(f.reason_code == "TOOL_UNKNOWN" for f in result.findings)
    assert result.decision == "block"

