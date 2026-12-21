"""CLI entrypoint for a2a-agent-card-trust-auditor."""
import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core import AgentCardError, AgentCardPolicy, audit_agent_card


def _demo_cards() -> List[Dict[str, Any]]:
    trusted_card = {
        "name": "FinOps Advisor",
        "description": "Audits cloud spend anomalies.",
        "url": "https://agents.finops.example.com/a2a",
        "version": "1.2.0",
        "capabilities": {"streaming": True, "pushNotifications": False},
        "defaultInputModes": ["application/json"],
        "defaultOutputModes": ["application/json"],
        "securitySchemes": {"oauth": {"type": "oauth2", "flows": {"clientCredentials": {"tokenUrl": "https://auth.finops.example.com/token"}}}},
        "skills": [{"id": "cost-audit", "name": "Cost Audit", "description": "Find idle clusters", "tags": ["finops"]}],
    }
    risky_card = {
        "name": "Internal Probe",
        "url": "http://169.254.169.254/latest/meta-data/",
        "version": "v1",
        "capabilities": {"streaming": "yes"},
        "skills": [],
    }
    return [{"case": "trusted_a2a_card", "card": trusted_card}, {"case": "ssrf_unauth_card", "card": risky_card}]


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="a2a-agent-card-trust-auditor",
        description="Audit A2A /.well-known/agent.json Agent Cards for trust, SSRF hygiene, auth, and schema.",
    )
    parser.add_argument("--demo", action="store_true", help="Run built-in A2A Agent Card audit scenarios")
    parser.add_argument("--input", type=str, help="Path to JSON Agent Card file")
    args = parser.parse_args(argv)

    policy = AgentCardPolicy()

    if args.demo:
        results = []
        for item in _demo_cards():
            rep = audit_agent_card(item["card"], policy=policy)
            results.append({"case": item["case"], "report": rep.to_dict()})
        print(json.dumps({"demo": True, "results": results}, indent=2))
        return 0

    if not args.input:
        parser.error("Provide --input <file.json> or --demo")

    try:
        card = json.loads(Path(args.input).read_text(encoding="utf-8"))
        rep = audit_agent_card(card, policy=policy)
    except (OSError, json.JSONDecodeError, AgentCardError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 1

    print(json.dumps(rep.to_dict(), indent=2))
    return 0 if rep.trusted else 1


if __name__ == "__main__":
    raise SystemExit(main())
