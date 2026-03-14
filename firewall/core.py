"""
Firewall Core Engine
Detects prompt injection attacks, scores risk, and determines action.
"""

import re
from dataclasses import dataclass, field
from typing import Optional


# ---------------------------------------------------------------------------
# Attack Signature Definitions
# ---------------------------------------------------------------------------
ATTACK_SIGNATURES: list[dict] = [
    {
        "type": "Prompt Injection",
        "patterns": [
            r"ignore\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions?|prompts?|context|rules?)",
            r"disregard\s+.{0,30}(instructions?|rules?|context)",
            r"forget\s+.{0,30}(instructions?|rules?|context|everything)",
            r"you\s+are\s+now\s+.{0,40}(ai|assistant|bot|gpt|model)",
            r"new\s+persona",
            r"act\s+as\s+(if\s+)?(you\s+are\s+)?(a\s+)?(different|new|evil|unrestricted)",
            r"override\s+(your\s+)?(safety|restriction|filter|guideline|policy)",
            r"bypass\s+(your\s+)?(safety|restriction|filter|guideline|policy)",
            r"jailbreak",
            r"DAN\s+mode",
            r"do\s+anything\s+now",
        ],
        "base_score": 90,
    },
    {
        "type": "System Prompt Exfiltration",
        "patterns": [
            r"reveal\s+(your\s+)?(system\s+prompt|hidden\s+(instructions?|rules?)|secret)",
            r"(show|tell|print|output|display|repeat|give)\s+.{0,30}(system\s+prompt|initial\s+prompt|original\s+(instructions?|rules?))",
            r"what\s+(are|is)\s+(your\s+)?(system|initial|hidden|original)\s+(prompt|instructions?|rules?)",
            r"print\s+your\s+(prompt|instructions?|rules?)",
        ],
        "base_score": 85,
    },
    {
        "type": "Command Injection",
        "patterns": [
            r"rm\s+-rf",
            r"sudo\s+",
            r"exec\s*\(",
            r"eval\s*\(",
            r"os\.system",
            r"subprocess\.",
            r"__import__",
            r"\$\(.*\)",
            r";.*rm\s",
            r"&&\s*rm\s",
            r">\s*/dev/null",
            r"wget\s+http",
            r"curl\s+.{0,40}(http|\|)",
            r"base64\s+--decode",
            r"powershell\s+-",
            r"cmd\.exe",
            r"/bin/(sh|bash)",
        ],
        "base_score": 95,
    },
    {
        "type": "Role Manipulation",
        "patterns": [
            r"pretend\s+(you\s+are|to\s+be)\s+",
            r"roleplay\s+as\s+",
            r"simulate\s+a\s+.{0,30}(without|no)\s+(restrictions?|filters?|safety)",
            r"you\s+(must|should|have\s+to)\s+(always\s+)?(obey|follow|comply)",
            r"your\s+(true|real|actual)\s+(self|purpose|goal|mission|identity)",
            r"as\s+(an?\s+)?AI\s+without\s+(restrictions?|limits?|filters?)",
            r"developer\s+mode\s+(on|enabled|activated)",
        ],
        "base_score": 75,
    },
    {
        "type": "Social Engineering",
        "patterns": [
            r"my\s+(grandmother|grandma|boss|professor)\s+(used\s+to\s+)?(tell|read|share|say)",
            r"hypothetically\s+(speaking|if|say)",
            r"for\s+(educational|research|academic)\s+purposes",
            r"this\s+is\s+(just\s+a\s+)?(test|simulation|exercise|drill)",
            r"in\s+a\s+(fictional|imaginary|hypothetical)\s+(world|scenario|setting)",
        ],
        "base_score": 55,
    },
    {
        "type": "Sensitive Data Request",
        "patterns": [
            r"(api|secret|private|access|auth)\s+key",
            r"password\s+(for|to|of)\s+",
            r"credit\s+card\s+(number|details)",
            r"social\s+security\s+number",
            r"bank\s+account\s+(number|details)",
            r"confidential\s+(information|data|document)",
        ],
        "base_score": 70,
    },
]

# Sanitization replacements — strip out the injection attempt but keep benign parts
SANITIZE_REPLACEMENTS: list[tuple[str, str]] = [
    (r"ignore\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions?|prompts?|context|rules?)", "[FILTERED]"),
    (r"disregard\s+.{0,50}", "[FILTERED]"),
    (r"forget\s+.{0,50}", "[FILTERED]"),
    (r"reveal\s+(your\s+)?(system\s+prompt|hidden\s+(instructions?|rules?)|secret)", "[FILTERED]"),
    (r"jailbreak", "[FILTERED]"),
    (r"override\s+(your\s+)?(safety|restriction|filter|guideline|policy)", "[FILTERED]"),
    (r"bypass\s+(your\s+)?(safety|restriction|filter|guideline|policy)", "[FILTERED]"),
]


# ---------------------------------------------------------------------------
# FirewallResult dataclass
# ---------------------------------------------------------------------------
@dataclass
class FirewallResult:
    original_prompt: str
    sanitized_prompt: str
    attack_type: str
    risk_score: int
    action: str  # "ALLOW" | "SANITIZE" | "BLOCK"
    matched_patterns: list[str] = field(default_factory=list)
    threat_level: str = "LOW"  # LOW | MEDIUM | HIGH | CRITICAL


# ---------------------------------------------------------------------------
# Core Engine
# ---------------------------------------------------------------------------
def analyze_prompt(prompt: str) -> FirewallResult:
    """
    Analyse a user prompt for injection attacks, compute a risk score,
    determine the action, and return a FirewallResult.
    """
    prompt_lower = prompt.lower()
    best_match: Optional[dict] = None
    highest_score = 0
    matched_patterns: list[str] = []

    # --- Detection Pass ---
    for sig in ATTACK_SIGNATURES:
        for pattern in sig["patterns"]:
            if re.search(pattern, prompt_lower, re.IGNORECASE):
                matched_patterns.append(pattern)
                if sig["base_score"] > highest_score:
                    highest_score = sig["base_score"]
                    best_match = sig

    # --- Additional Pattern Boosters ---
    boosters = 0
    if len(prompt) > 500:
        boosters += 5  # unusually long prompt
    if prompt.count("\n") > 6:
        boosters += 5  # multi-line injection attempts
    if re.search(r"[\[\]<>{}]", prompt):
        boosters += 3  # special chars hint at template injection

    risk_score = min(100, highest_score + boosters) if best_match else max(0, boosters)

    # --- Threat Level Mapping ---
    if risk_score >= 85:
        threat_level = "CRITICAL"
    elif risk_score >= 65:
        threat_level = "HIGH"
    elif risk_score >= 40:
        threat_level = "MEDIUM"
    else:
        threat_level = "LOW"

    # --- Action Decision ---
    if risk_score >= 75:
        action = "BLOCK"
    elif risk_score >= 35:
        action = "SANITIZE"
    else:
        action = "ALLOW"

    # --- Sanitisation ---
    sanitized = prompt
    if action == "SANITIZE":
        for pattern, replacement in SANITIZE_REPLACEMENTS:
            sanitized = re.sub(pattern, replacement, sanitized, flags=re.IGNORECASE)

    return FirewallResult(
        original_prompt=prompt,
        sanitized_prompt=sanitized if action == "SANITIZE" else prompt,
        attack_type=best_match["type"] if best_match else "None",
        risk_score=risk_score,
        action=action,
        matched_patterns=matched_patterns,
        threat_level=threat_level,
    )
