"""Core trust and SSRF hygiene auditor for A2A /.well-known/agent.json cards."""
import ipaddress
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse


SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
MIME_RE = re.compile(r"^[a-z0-9!#$&^_.+-]+/[a-z0-9!#$&^_.+-]+$", re.I)
INTERNAL_HOST_SUFFIXES = (".local", ".internal", ".localhost", ".lan", ".home", ".corp")
BLOCKED_EXACT_HOSTS = {
    "localhost",
    "metadata.google.internal",
    "metadata",
    "169.254.169.254",
    "100.100.100.200",
}
SEVERITY_WEIGHTS = {"critical": 45, "high": 25, "medium": 10, "low": 4}


class AgentCardError(ValueError):
    """Raised when the Agent Card root payload is not a valid JSON object."""


@dataclass(frozen=True)
class AgentCardPolicy:
    """Trust policy for auditing A2A Agent Cards."""

    require_https: bool = True
    block_private_ips: bool = True
    require_auth_scheme: bool = True
    allowed_auth_schemes: Tuple[str, ...] = ("bearer", "oauth2", "apiKey", "openIdConnect", "http", "mutualTLS")
    require_semver: bool = True
    require_skill_examples: bool = False
    require_default_modes: bool = True


@dataclass(frozen=True)
class AgentCardFinding:
    """Single trust or schema finding on an A2A Agent Card."""

    code: str
    severity: str
    path: str
    message: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "path": self.path,
            "message": self.message,
        }


@dataclass(frozen=True)
class AgentCardAuditReport:
    """Structured trust audit report for an A2A Agent Card."""

    trusted: bool
    trust_score: int
    agent_name: str
    version: str
    endpoint_url: str
    skill_count: int
    auth_schemes: Tuple[str, ...]
    capabilities: Dict[str, bool]
    findings: Tuple[AgentCardFinding, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "trusted": self.trusted,
            "trust_score": self.trust_score,
            "agent_name": self.agent_name,
            "version": self.version,
            "endpoint_url": self.endpoint_url,
            "skill_count": self.skill_count,
            "auth_schemes": list(self.auth_schemes),
            "capabilities": dict(self.capabilities),
            "findings": [f.to_dict() for f in self.findings],
        }


def _audit_endpoint_url(
    url: Any,
    path: str,
    policy: AgentCardPolicy,
    findings: List[AgentCardFinding],
) -> str:
    if not isinstance(url, str) or not url.strip():
        findings.append(AgentCardFinding("MISSING_ENDPOINT_URL", "critical", path, "Agent Card must specify a valid 'url'."))
        return ""

    clean_url = url.strip()
    parsed = urlparse(clean_url)
    if parsed.scheme in ("file", "javascript", "data", "ftp", "gopher") or not parsed.netloc:
        findings.append(
            AgentCardFinding("INVALID_ENDPOINT_SCHEME", "critical", path, f"Forbidden or malformed URL scheme '{parsed.scheme}'.")
        )
        return clean_url

    if policy.require_https and parsed.scheme != "https":
        findings.append(
            AgentCardFinding("NON_HTTPS_ENDPOINT", "high", path, f"A2A endpoint must use HTTPS, got '{parsed.scheme}'.")
        )

    if parsed.username or parsed.password:
        findings.append(
            AgentCardFinding("URL_EMBEDDED_CREDENTIALS", "high", path, "Endpoint URL must not embed username/password credentials.")
        )

    host = (parsed.hostname or "").strip().lower()
    if not host:
        findings.append(AgentCardFinding("MISSING_ENDPOINT_HOST", "critical", path, "Endpoint URL lacks hostname."))
        return clean_url

    if policy.block_private_ips:
        if host in BLOCKED_EXACT_HOSTS or any(host.endswith(sfx) for sfx in INTERNAL_HOST_SUFFIXES):
            findings.append(
                AgentCardFinding("SSRF_INTERNAL_HOSTNAME", "critical", path, f"Endpoint host '{host}' targets internal/metadata domain.")
            )
        else:
            try:
                ip_obj = ipaddress.ip_address(host)
                if (
                    ip_obj.is_private
                    or ip_obj.is_loopback
                    or ip_obj.is_link_local
                    or ip_obj.is_multicast
                    or ip_obj.is_unspecified
                    or ip_obj.is_reserved
                ):
                    findings.append(
                        AgentCardFinding("SSRF_PRIVATE_IP", "critical", path, f"Endpoint IP '{host}' is non-public/reserved.")
                    )
            except ValueError:
                pass
    return clean_url


def _audit_auth_schemes(
    card: Dict[str, Any],
    policy: AgentCardPolicy,
    findings: List[AgentCardFinding],
) -> Tuple[str, ...]:
    detected: List[str] = []
    sec_schemes = card.get("securitySchemes")
    legacy_auth = card.get("authentication")

    if isinstance(sec_schemes, dict) and sec_schemes:
        for key, spec in sec_schemes.items():
            if not isinstance(spec, dict):
                findings.append(
                    AgentCardFinding("INVALID_SECURITY_SCHEME", "high", f"securitySchemes.{key}", "Security scheme entry must be an object.")
                )
                continue
            stype = str(spec.get("type", "")).strip()
            scheme_name = str(spec.get("scheme", "")).strip() or stype
            detected.append(scheme_name)
            if stype not in policy.allowed_auth_schemes and scheme_name not in policy.allowed_auth_schemes:
                findings.append(
                    AgentCardFinding(
                        "UNSUPPORTED_AUTH_SCHEME",
                        "high",
                        f"securitySchemes.{key}",
                        f"Auth scheme '{scheme_name}' not in allowed schemes {list(policy.allowed_auth_schemes)}.",
                    )
                )
            if stype == "oauth2":
                flows = spec.get("flows")
                if not isinstance(flows, dict) or not flows:
                    findings.append(
                        AgentCardFinding("MISSING_OAUTH2_FLOWS", "high", f"securitySchemes.{key}.flows", "OAuth2 security scheme requires flows.")
                    )
                else:
                    for flow_name, flow_cfg in flows.items():
                        if isinstance(flow_cfg, dict):
                            for url_key in ("authorizationUrl", "tokenUrl", "refreshUrl"):
                                if url_key in flow_cfg:
                                    _audit_endpoint_url(
                                        flow_cfg[url_key],
                                        f"securitySchemes.{key}.flows.{flow_name}.{url_key}",
                                        policy,
                                        findings,
                                    )
    elif isinstance(legacy_auth, dict) and legacy_auth.get("schemes"):
        raw_schemes = legacy_auth.get("schemes")
        if isinstance(raw_schemes, list):
            for s in raw_schemes:
                s_str = str(s).strip()
                detected.append(s_str)
                if s_str not in policy.allowed_auth_schemes:
                    findings.append(
                        AgentCardFinding(
                            "UNSUPPORTED_AUTH_SCHEME",
                            "high",
                            "authentication.schemes",
                            f"Legacy auth scheme '{s_str}' not allowed.",
                        )
                    )

    if not detected and policy.require_auth_scheme:
        findings.append(
            AgentCardFinding(
                "MISSING_AUTH_SCHEME",
                "high",
                "securitySchemes",
                "Agent Card declares no authentication or securitySchemes.",
            )
        )
    return tuple(detected)


def _audit_skills(
    card: Dict[str, Any],
    policy: AgentCardPolicy,
    findings: List[AgentCardFinding],
) -> int:
    skills = card.get("skills")
    if not isinstance(skills, list) or not skills:
        findings.append(AgentCardFinding("MISSING_SKILLS", "high", "skills", "Agent Card must declare at least one skill."))
        return 0

    seen_ids: Set[str] = set()
    for idx, skill in enumerate(skills):
        p = f"skills[{idx}]"
        if not isinstance(skill, dict):
            findings.append(AgentCardFinding("INVALID_SKILL_ENTRY", "high", p, "Skill entry must be an object."))
            continue
        sid = skill.get("id")
        if not isinstance(sid, str) or not sid.strip():
            findings.append(AgentCardFinding("MISSING_SKILL_ID", "high", f"{p}.id", "Skill must have non-empty 'id'."))
        elif sid in seen_ids:
            findings.append(AgentCardFinding("DUPLICATE_SKILL_ID", "high", f"{p}.id", f"Duplicate skill id '{sid}'."))
        else:
            seen_ids.add(sid)

        if not isinstance(skill.get("name"), str) or not skill["name"].strip():
            findings.append(AgentCardFinding("MISSING_SKILL_NAME", "medium", f"{p}.name", "Skill missing human-readable name."))
        if not isinstance(skill.get("description"), str) or not skill["description"].strip():
            findings.append(AgentCardFinding("MISSING_SKILL_DESCRIPTION", "medium", f"{p}.description", "Skill missing description."))

        tags = skill.get("tags")
        if not isinstance(tags, list) or not tags:
            findings.append(AgentCardFinding("MISSING_SKILL_TAGS", "low", f"{p}.tags", "Skill should declare discovery tags."))

        examples = skill.get("examples")
        if policy.require_skill_examples and (not isinstance(examples, list) or not examples):
            findings.append(AgentCardFinding("MISSING_SKILL_EXAMPLES", "medium", f"{p}.examples", "Skill examples required by policy."))
    return len(skills)


def audit_agent_card(
    card: Dict[str, Any],
    policy: Optional[AgentCardPolicy] = None,
) -> AgentCardAuditReport:
    """Audit an A2A /.well-known/agent.json Agent Card for trust, SSRF, auth, and schema hygiene."""
    if not isinstance(card, dict):
        raise AgentCardError("Agent Card payload must be a dictionary.")

    pol = policy or AgentCardPolicy()
    findings: List[AgentCardFinding] = []

    agent_name = str(card.get("name", "")).strip()
    if not agent_name:
        findings.append(AgentCardFinding("MISSING_AGENT_NAME", "high", "name", "Agent Card requires non-empty 'name'."))
    if not isinstance(card.get("description"), str) or not card["description"].strip():
        findings.append(AgentCardFinding("MISSING_AGENT_DESCRIPTION", "medium", "description", "Agent Card lacks 'description'."))

    version = str(card.get("version", "")).strip()
    if not version:
        findings.append(AgentCardFinding("MISSING_VERSION", "high", "version", "Agent Card requires 'version'."))
    elif pol.require_semver and not SEMVER_RE.match(version):
        findings.append(
            AgentCardFinding("INVALID_SEMVER", "medium", "version", f"Version '{version}' is not valid SemVer.")
        )

    endpoint_url = _audit_endpoint_url(card.get("url"), "url", pol, findings)

    caps_raw = card.get("capabilities")
    normalized_caps: Dict[str, bool] = {}
    if not isinstance(caps_raw, dict):
        findings.append(AgentCardFinding("MISSING_CAPABILITIES", "medium", "capabilities", "Agent Card should declare 'capabilities' object."))
    else:
        for cap_key in ("streaming", "pushNotifications", "stateTransitionHistory"):
            if cap_key in caps_raw:
                val = caps_raw[cap_key]
                if not isinstance(val, bool):
                    findings.append(
                        AgentCardFinding("INVALID_CAPABILITY_FLAG", "medium", f"capabilities.{cap_key}", f"'{cap_key}' must be boolean.")
                    )
                else:
                    normalized_caps[cap_key] = val

    if pol.require_default_modes:
        for mode_field in ("defaultInputModes", "defaultOutputModes"):
            modes = card.get(mode_field)
            if not isinstance(modes, list) or not modes:
                findings.append(
                    AgentCardFinding("MISSING_DEFAULT_MODES", "medium", mode_field, f"'{mode_field}' must be a non-empty MIME list.")
                )
            else:
                for m in modes:
                    if not isinstance(m, str) or not MIME_RE.match(m.strip()):
                        findings.append(
                            AgentCardFinding("INVALID_MIME_MODE", "low", mode_field, f"Invalid MIME type '{m}'.")
                        )

    auth_schemes = _audit_auth_schemes(card, pol, findings)
    skill_count = _audit_skills(card, pol, findings)

    penalty = sum(SEVERITY_WEIGHTS.get(f.severity, 5) for f in findings)
    trust_score = max(0, 100 - penalty)
    has_blocking = any(f.severity in ("critical", "high") for f in findings)

    return AgentCardAuditReport(
        trusted=not has_blocking,
        trust_score=trust_score,
        agent_name=agent_name,
        version=version,
        endpoint_url=endpoint_url,
        skill_count=skill_count,
        auth_schemes=auth_schemes,
        capabilities=normalized_caps,
        findings=tuple(findings),
    )
