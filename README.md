# A2A Agent Card Trust Auditor ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="A2A Agent Card Trust Auditor Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/a2a-agent-card-trust-auditor/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/a2a-agent-card-trust-auditor?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/a2a-agent-card-trust-auditor/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**A2A Agent Card Trust Auditor** is a production-ready developer tool and connector: Audits A2A well-known agent.json cards for skill schema completeness, auth schemes, HTTPS/SSRF endpoint hygiene, capabilities, and SemVer formatting.

---

## 🚀 Problem Statement

Agent-to-Agent (A2A) discovery relies on /.well-known/agent.json Agent Cards; unvalidated cards with SSRF internal IPs, missing auth schemes, malformed SemVer versions, or incomplete skill definitions expose orchestrators to SSRF and unauthenticated agent calls.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    Card["/.well-known/agent.json"] --> Meta["Metadata & SemVer Check"]
    Card --> Net["HTTPS & SSRF IP Hygiene"]
    Card --> Auth["Auth Scheme Verifier"]
    Card --> Skill["Skills & Capabilities Lint"]
    Meta --> Score["Trust Score Engine"]
    Net --> Score
    Auth --> Score
    Skill --> Score
    Score --> Out["AgentCardAuditReport"]
```

---

## 📊 Performance Benchmarks

| Metric | Raw JSON Fetch | Hostname String Check | A2A Agent Card Trust Auditor | Improvement |
|---|---|---|---|---|
| SSRF Endpoint Blocking | 0% blocked | Regex localhost only | ipaddress + metadata + scheme | **Full SSRF hygiene** |
| Auth Scheme Enforcement | Optional/ignored | Key check only | Schemes + OAuth HTTPS check | **No unauthenticated A2A** |
| Skill Discovery Quality | Unchecked | Non-empty list | Unique IDs + tags + examples | **Reliable agent routing** |

---

## 🛠️ Installation & Quickstart

```bash
pip install a2a_agent_card_trust_auditor
```

### Python API

```python
from a2a_agent_card_trust_auditor import AgentCardPolicy, audit_agent_card

card = {
    "name": "Travel Planner Agent",
    "description": "Plans multi-leg flights and hotel itineraries.",
    "url": "https://agents.example.com/a2a/travel",
    "version": "1.4.2",
    "capabilities": {"streaming": True, "pushNotifications": False},
    "defaultInputModes": ["text/plain", "application/json"],
    "defaultOutputModes": ["application/json"],
    "securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}},
    "security": [{"bearerAuth": []}],
    "skills": [
        {
            "id": "plan-trip",
            "name": "Plan Trip",
            "description": "Build a day-by-day itinerary.",
            "tags": ["travel", "flights"],
            "examples": ["Plan a 3-day trip to Tokyo"],
        }
    ],
}

report = audit_agent_card(card, policy=AgentCardPolicy())
print(report.trusted, report.trust_score, report.auth_schemes)
```

### CLI Usage

```bash
a2a-agent-card-trust-auditor --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
