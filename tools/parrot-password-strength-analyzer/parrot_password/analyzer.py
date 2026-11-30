"""Local password strength analysis. Passwords are never logged or stored."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name


COMMON_PASSWORDS = {
    "password", "password1", "password123", "123456", "12345678", "123456789",
    "1234567890", "12345", "1234", "111111", "123123", "abc123", "qwerty",
    "qwerty123", "qwertyuiop", "admin", "administrator", "letmein", "welcome",
    "welcome1", "monkey", "dragon", "master", "sunshine", "princess", "football",
    "baseball", "soccer", "iloveyou", "trustno1", "batman", "superman", "michael",
    "shadow", "ashley", "bailey", "passw0rd", "p@ssw0rd", "p@ssword", "secret",
    "changeme", "default", "guest", "test", "testing", "user", "root", "toor",
    "login", "access", "hello", "freedom", "whatever", "qazwsx", "zaq12wsx",
    "1q2w3e", "1q2w3e4r", "1qaz2wsx", "asdfgh", "asdfghjkl", "zxcvbnm",
    "computer", "internet", "samsung", "google", "facebook", "linkedin",
    "starwars", "pokemon", "naruto", "minecraft", "fortnite", "summer", "winter",
    "spring", "autumn", "january", "february", "march", "april", "may", "june",
    "july", "august", "september", "october", "november", "december",
}

LEET_MAP = str.maketrans({"@": "a", "4": "a", "3": "e", "1": "i", "!": "i", "0": "o", "$": "s", "5": "s", "7": "t", "+": "t"})
PARTIAL_LEET_MAP = str.maketrans({"@": "a", "4": "a", "0": "o", "$": "s", "5": "s", "7": "t", "+": "t"})
KEYBOARD_ROWS = ("qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890", "0987654321")
SCORE_LABELS = ("VERY WEAK", "WEAK", "FAIR", "STRONG", "VERY STRONG")


@dataclass(slots=True)
class Policy:
    min_length: int = 12
    require_lower: bool = False
    require_upper: bool = False
    require_digit: bool = False
    require_symbol: bool = False
    avoid_terms: tuple[str, ...] = ()


@dataclass(slots=True)
class Finding:
    id: str
    title: str
    severity: Severity
    detail: str
    recommendation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity.label,
            "detail": self.detail,
            "recommendation": self.recommendation,
        }


@dataclass(slots=True)
class Analysis:
    score: int
    label: str
    entropy_bits: float
    length: int
    unique_characters: int
    classes: dict[str, bool]
    findings: list[Finding] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)
    crack_times: dict[str, str] = field(default_factory=dict)
    policy_passed: bool = True
    policy_violations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "label": self.label,
            "entropy_bits": round(self.entropy_bits, 2),
            "length": self.length,
            "unique_characters": self.unique_characters,
            "classes": self.classes,
            "findings": [item.to_dict() for item in self.findings],
            "recommendations": self.recommendations,
            "crack_times": self.crack_times,
            "policy_passed": self.policy_passed,
            "policy_violations": self.policy_violations,
        }


def _normalize_leet(value: str) -> str:
    return value.lower().translate(LEET_MAP)


def _has_sequence(value: str, minimum: int = 4) -> bool:
    lowered = value.lower()
    for index in range(len(lowered) - minimum + 1):
        window = lowered[index : index + minimum]
        codes = [ord(char) for char in window]
        if all(b - a == 1 for a, b in zip(codes, codes[1:])):
            return True
        if all(a - b == 1 for a, b in zip(codes, codes[1:])):
            return True
    return False


def _has_keyboard_pattern(value: str, minimum: int = 4) -> bool:
    lowered = value.lower()
    for row in KEYBOARD_ROWS:
        for index in range(len(row) - minimum + 1):
            if row[index : index + minimum] in lowered:
                return True
    return False


def _has_repeated_group(value: str) -> bool:
    return bool(re.search(r"(.{2,4})\1{2,}", value))


def _format_duration(seconds: float) -> str:
    if seconds < 1:
        return "instant"
    if seconds < 60:
        return f"{seconds:.0f} seconds"
    if seconds < 3600:
        return f"{seconds / 60:.0f} minutes"
    if seconds < 86400:
        return f"{seconds / 3600:.0f} hours"
    if seconds < 31536000:
        return f"{seconds / 86400:.0f} days"
    years = seconds / 31536000
    if years < 1000:
        return f"{years:.0f} years"
    if years < 1_000_000:
        return f"{years / 1000:.0f} thousand years"
    if years < 1_000_000_000:
        return f"{years / 1_000_000:.0f} million years"
    return "centuries+"


def analyze_password(password: str, policy: Policy | None = None) -> Analysis:
    policy = policy or Policy()
    length = len(password)
    classes = {
        "lower": bool(re.search(r"[a-z]", password)),
        "upper": bool(re.search(r"[A-Z]", password)),
        "digit": bool(re.search(r"\d", password)),
        "symbol": bool(re.search(r"[^A-Za-z0-9]", password)),
    }
    unique = len(set(password))
    findings: list[Finding] = []
    recommendations: list[str] = []

    pool = 0
    if classes["lower"]:
        pool += 26
    if classes["upper"]:
        pool += 26
    if classes["digit"]:
        pool += 10
    if classes["symbol"]:
        pool += 33
    entropy = length * math.log2(pool) if pool and length else 0.0

    base = password.lower()
    variants = {base, base.translate(PARTIAL_LEET_MAP), _normalize_leet(password)}
    common_match = False
    for variant in variants:
        candidates = {
            variant,
            re.sub(r"[^a-z]", "", variant),
            re.sub(r"\d+$", "", variant),
            re.sub(r"[^a-z]", "", re.sub(r"\d+$", "", variant)),
        }
        if candidates & COMMON_PASSWORDS:
            common_match = True
            break
    if common_match:
        findings.append(Finding("PWD-001", "Common password detected", Severity.CRITICAL, "The password or its normalized form appears in a common-password list.", "Choose a unique passphrase or a randomly generated secret."))
        entropy = min(entropy, 10.0)

    personal_hits = [term for term in policy.avoid_terms if len(term) >= 3 and term.lower() in password.lower()]
    if personal_hits:
        findings.append(Finding("PWD-002", "Personal or contextual term detected", Severity.HIGH, "The password contains a supplied personal/contextual term.", "Avoid names, usernames, email addresses, company names, and site names."))
        entropy = min(entropy, 20.0)

    if length < 8:
        findings.append(Finding("PWD-003", "Password is too short", Severity.HIGH, "Fewer than 8 characters is vulnerable to rapid guessing.", "Use at least 12 characters; 16 or more is preferred."))
        entropy = min(entropy, 28.0)
    elif length < 12:
        findings.append(Finding("PWD-003", "Password is shorter than recommended", Severity.MEDIUM, "Fewer than 12 characters provides limited resistance to offline attacks.", "Use at least 12 characters; 16 or more is preferred."))
    elif length < 16:
        findings.append(Finding("PWD-003", "Password could be longer", Severity.LOW, "Longer secrets substantially increase guessing cost.", "Consider 16 or more characters or a multi-word passphrase."))

    if re.search(r"(.)\1{2,}", password):
        findings.append(Finding("PWD-004", "Repeated characters detected", Severity.MEDIUM, "Runs of the same character reduce effective randomness.", "Avoid repeated characters such as aaa or 1111."))
        entropy *= 0.8
    if _has_repeated_group(password):
        findings.append(Finding("PWD-005", "Repeated pattern detected", Severity.MEDIUM, "A repeated multi-character pattern makes the password easier to guess.", "Avoid repeating blocks such as ababab or passpasspass."))
        entropy *= 0.75
    if _has_sequence(password):
        findings.append(Finding("PWD-006", "Sequential characters detected", Severity.MEDIUM, "Alphabetical or numeric sequences are predictable.", "Avoid sequences such as abcd, 1234, or dcba."))
        entropy *= 0.75
    if _has_keyboard_pattern(password):
        findings.append(Finding("PWD-007", "Keyboard pattern detected", Severity.MEDIUM, "Keyboard-row patterns are included in many cracking dictionaries.", "Avoid patterns such as qwerty, asdf, or zxcv."))
        entropy *= 0.7
    if re.search(r"(?:19|20)\d{2}", password):
        findings.append(Finding("PWD-008", "Year-like pattern detected", Severity.LOW, "Years are common password suffixes and are easily guessed.", "Avoid birth years, anniversaries, and current-year suffixes."))
        entropy *= 0.9

    active_classes = sum(classes.values())
    if active_classes == 1:
        findings.append(Finding("PWD-009", "Only one character class used", Severity.LOW, "A single character class reduces the search space.", "Mix character classes or use a longer random passphrase."))
    if unique <= max(2, length // 3) and length >= 6:
        findings.append(Finding("PWD-010", "Low character diversity", Severity.MEDIUM, "The password reuses a small set of characters.", "Use a wider variety of characters or a randomly generated secret."))
        entropy *= 0.8

    entropy = max(0.0, entropy)
    if common_match:
        score = 0
    elif entropy < 28:
        score = 0
    elif entropy < 36:
        score = 1
    elif entropy < 60:
        score = 2
    elif entropy < 80:
        score = 3
    else:
        score = 4
    if length < 8:
        score = min(score, 1)

    violations: list[str] = []
    if length < policy.min_length:
        violations.append(f"Minimum length is {policy.min_length}; got {length}.")
    for key, required in (("lower", policy.require_lower), ("upper", policy.require_upper), ("digit", policy.require_digit), ("symbol", policy.require_symbol)):
        if required and not classes[key]:
            violations.append(f"Required character class missing: {key}.")
    if common_match:
        violations.append("Common passwords are not allowed.")
    if personal_hits:
        violations.append("Personal/contextual terms are not allowed.")

    if score <= 1:
        recommendations.append("Use a password manager to generate and store a unique random secret.")
    if length < 16:
        recommendations.append("Prefer 16+ characters or a 6+ word random passphrase.")
    if common_match or personal_hits:
        recommendations.append("Never reuse passwords across accounts or services.")
    if not recommendations:
        recommendations.append("Store this secret in a password manager and enable multi-factor authentication.")

    guesses = 2 ** min(entropy, 1024) / 2
    crack_times = {
        "online_throttled_10_per_second": _format_duration(guesses / 10),
        "online_unthrottled_10k_per_second": _format_duration(guesses / 10_000),
        "offline_slow_100m_per_second": _format_duration(guesses / 100_000_000),
        "offline_fast_1t_per_second": _format_duration(guesses / 1_000_000_000_000),
    }

    return Analysis(
        score=score,
        label=SCORE_LABELS[score],
        entropy_bits=entropy,
        length=length,
        unique_characters=unique,
        classes=classes,
        findings=sorted(findings, key=lambda item: (-int(item.severity), item.id)),
        recommendations=list(dict.fromkeys(recommendations)),
        crack_times=crack_times,
        policy_passed=not violations,
        policy_violations=violations,
    )
