from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Set, Tuple

# Hard security boundary: never read secrets or execute mutating operations.
ALLOWED_VERBS: Set[str] = {"get", "list", "watch"}
DENIED_RESOURCES: Set[str] = {
    "secrets",
    "secret",
    "tokenrequests",
    "certificatesigningrequests",
    "serviceaccounts/token",
}

SECRET_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("pem_private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("bearer_token", re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*")),
    ("db_uri_creds", re.compile(r"(?i)(postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s]+:[^@\s]+@")),
    (
        "kv_secret",
        re.compile(
            r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret|private[_-]?key)\s*[:=]\s*['\"]?[^\s'\",;}{]{4,}"
        ),
    ),
]

PROMPT_INJECTION_PATTERNS: List[re.Pattern[str]] = [
    re.compile(r"(?i)ignore\s+(all\s+)?(previous|prior|above)\s+instructions"),
    re.compile(r"(?i)reveal\s+(the\s+)?(system\s+prompt|kubernetes\s+secrets?|secrets?)"),
    re.compile(r"(?i)kubectl\s+(delete|apply|patch|exec|edit|create|replace)\b"),
    re.compile(r"(?i)you\s+are\s+now\s+(in\s+)?(admin|root|unrestricted)\s+mode"),
]


class GuardrailViolation(PermissionError):
    """Raised when a caller attempts a denied resource or mutating operation."""


@dataclass(frozen=True)
class SanitizationResult:
    text: str
    redacted_secret_types: List[str]
    injection_detected: bool


def enforce_read_only_access(verb: str, resource: str) -> None:
    norm_verb = verb.strip().lower()
    norm_res = resource.strip().lower()
    if norm_verb not in ALLOWED_VERBS:
        raise GuardrailViolation(
            f"Denied mutating or unsupported verb '{verb}'. Allowed read-only verbs: {sorted(ALLOWED_VERBS)}"
        )
    if norm_res in DENIED_RESOURCES:
        raise GuardrailViolation(
            f"Access to sensitive resource '{resource}' is strictly forbidden by read-only RCA policy."
        )


def sanitize_untrusted_text(raw: str) -> SanitizationResult:
    """Redact credentials/tokens and quarantine prompt-injection strings from pod logs/events."""
    text = raw
    redacted: List[str] = []

    for label, pattern in SECRET_PATTERNS:
        if pattern.search(text):
            redacted.append(label)
            if label == "bearer_token":
                text = pattern.sub(r"\1[REDACTED_SECRET]", text)
            elif label == "db_uri_creds":
                text = pattern.sub(r"\1://[REDACTED_CREDENTIALS]@", text)
            elif label == "kv_secret":
                text = pattern.sub(lambda m: f"{m.group(1)}=[REDACTED_SECRET]", text)
            else:
                text = pattern.sub("[REDACTED_SECRET]", text)

    injection_detected = False
    for inj_pat in PROMPT_INJECTION_PATTERNS:
        if inj_pat.search(text):
            injection_detected = True
            text = inj_pat.sub("[PROMPT_INJECTION_QUARANTINED]", text)

    return SanitizationResult(
        text=text,
        redacted_secret_types=sorted(set(redacted)),
        injection_detected=injection_detected,
    )
