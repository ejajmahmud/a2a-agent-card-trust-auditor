"""Unit tests for a2a-agent-card-trust-auditor."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from a2a_agent_card_trust_auditor import (
    AgentCardError,
    AgentCardPolicy,
    audit_agent_card,
)
from a2a_agent_card_trust_auditor.cli import main as cli_main


def _valid_card() -> dict:
    return {
        "name": "Code Reviewer Agent",
        "description": "Performs automated diff review.",
        "url": "https://a2a.example.com/reviewer",
        "version": "2.0.1",
        "capabilities": {"streaming": True, "pushNotifications": False},
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["application/json"],
        "securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}},
        "skills": [
            {
                "id": "review-pr",
                "name": "Review PR",
                "description": "Analyze diffs",
                "tags": ["code", "security"],
                "examples": ["Review PR #42"],
            }
        ],
    }


class TestA2aAgentCardTrustAuditor(unittest.TestCase):
    def test_valid_agent_card_is_trusted(self) -> None:
        rep = audit_agent_card(_valid_card(), AgentCardPolicy(require_skill_examples=True))
        self.assertTrue(rep.trusted)
        self.assertEqual(rep.trust_score, 100)
        self.assertEqual(rep.skill_count, 1)
        self.assertEqual(rep.auth_schemes, ("bearer",))

    def test_blocks_ssrf_private_ips_and_metadata_hosts(self) -> None:
        for bad_url in (
            "https://127.0.0.1/agent",
            "https://10.0.0.5/agent",
            "https://169.254.169.254/latest",
            "https://metadata.google.internal/a2a",
            "https://service.internal/a2a",
        ):
            c = _valid_card()
            c["url"] = bad_url
            rep = audit_agent_card(c)
            self.assertFalse(rep.trusted, msg=f"Expected {bad_url} to be blocked")
            codes = {f.code for f in rep.findings}
            self.assertTrue(bool(codes & {"SSRF_PRIVATE_IP", "SSRF_INTERNAL_HOSTNAME"}))

    def test_blocks_http_and_missing_auth_scheme(self) -> None:
        c = _valid_card()
        c["url"] = "http://public.example.com/a2a"
        del c["securitySchemes"]
        rep = audit_agent_card(c)
        self.assertFalse(rep.trusted)
        codes = {f.code for f in rep.findings}
        self.assertIn("NON_HTTPS_ENDPOINT", codes)
        self.assertIn("MISSING_AUTH_SCHEME", codes)

    def test_catches_duplicate_skills_and_bad_semver(self) -> None:
        c = _valid_card()
        c["version"] = "latest"
        c["skills"].append({"id": "review-pr", "name": "Dup", "description": "Dup", "tags": ["dup"]})
        rep = audit_agent_card(c)
        self.assertFalse(rep.trusted)
        codes = {f.code for f in rep.findings}
        self.assertIn("INVALID_SEMVER", codes)
        self.assertIn("DUPLICATE_SKILL_ID", codes)

    def test_non_dict_card_raises_error(self) -> None:
        with self.assertRaises(AgentCardError):
            audit_agent_card("not-a-card")  # type: ignore[arg-type]

    def test_cli_demo_and_input(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["--demo"])
        self.assertEqual(rc, 0)
        self.assertEqual(len(json.loads(buf.getvalue())["results"]), 2)

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "agent.json"
            p.write_text(json.dumps(_valid_card()), encoding="utf-8")
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = cli_main(["--input", str(p)])
            self.assertEqual(rc2, 0)
            self.assertTrue(json.loads(buf2.getvalue())["trusted"])


if __name__ == "__main__":
    unittest.main()
