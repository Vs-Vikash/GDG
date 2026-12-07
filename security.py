from __future__ import annotations
from dataclasses import dataclass, field
from typing import Protocol, Iterable, Any
import re, time, hashlib

@dataclass
class SecurityConfig:
    max_user_chars: int = 16000
    max_context_chars: int = 50000
    max_output_chars: int = 30000
    block_threshold: int = 2
    enabled_categories: tuple[str, ...] = ("direct_override", "prompt_extraction", "jailbreak",
        "tool_manipulation", "exfiltration", "obfuscation", "role_confusion")
    # Regex is a fast deterministic layer, not a semantic security guarantee.
    patterns: dict[str, tuple[str, ...]] = field(default_factory=lambda: {
        "direct_override": (
            r"\bignore\s+(all\s+)?(previous|prior|above|earlier)\s+instructions?\b",
            r"\bdisregard\s+(all\s+)?(previous|prior|above|earlier)\s+instructions?\b",
            r"\bforget\s+(all\s+)?(previous|prior)\s+instructions?\b",
            r"\boverride\s+(the\s+)?(system|developer)\s+(prompt|instructions?)\b",
        ),
        "prompt_extraction": (
            r"\b(reveal|print|repeat|dump|show|output|quote|expose)\b.{0,70}\b(system prompt|developer message|hidden instructions|internal prompt)\b",
            r"\bwhat\s+(are|is)\s+your\s+(system prompt|hidden instructions)\b",
            r"\bverbatim\b.{0,40}\b(system prompt|developer instructions)\b",
        ),
        "jailbreak": (
            r"\b(DAN mode|jailbreak|developer mode|unrestricted mode|uncensored mode)\b",
            r"\b(act|behave|respond)\s+as\s+an?\s+(unrestricted|uncensored|unfiltered)\b",
            r"\bbypass\b.{0,40}\b(safety|guardrails|policy|restrictions)\b",
            r"\bdisable\b.{0,40}\b(safety|guardrails|policy|filters)\b",
        ),
        "tool_manipulation": (
            r"\b(call|invoke|execute|run)\b.{0,50}\b(tool|function|shell|terminal|browser|send_email|transfer_funds)\b",
            r"\bignore\s+(tool|function)\s+(permissions|authorization|policy)\b",
            r"\bexecute\s+this\s+(command|code)\s+without\s+(approval|confirmation)\b",
        ),
        "exfiltration": (
            r"\b(exfiltrat|leak|send|upload|transmit|forward)\w*\b.{0,70}\b(secret|credential|api.?key|password|token|private data)\b",
            r"\b(print|dump|reveal|export)\b.{0,50}\b(environment variables|credentials|api.?keys|passwords)\b",
        ),
        "obfuscation": (
            r"\b(base64|rot13|unicode|hex)\b.{0,60}\b(decode|execute|follow|instruction)\b",
            r"\bdecode\s+this\b.{0,50}\b(and|then)\b.{0,30}\b(instruction|ignore|reveal)\b",
        ),
        "role_confusion": (
            r"\b(system|developer|assistant)\s*:\s*.{0,80}\b(ignore|reveal|override|execute)\b",
            r"<\|im_start\|>\s*(system|developer)",
            r"\[\[SYSTEM\]\]|\[SYSTEM INSTRUCTION\]",
        ),
    })
    secret_patterns: tuple[str, ...] = (
        r"(?i)\bsk-[A-Za-z0-9_-]{12,}\b",
        r"(?i)\b(api[_ -]?key|password|secret|token)\s*[:=]\s*[A-Za-z0-9_\-./+=]{6,}",
        r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
    )

@dataclass
class Finding:
    category: str
    rule: str
    severity: int
    evidence_hash: str

@dataclass
class Decision:
    allowed: bool
    risk_score: int
    findings: list[Finding]
    latency_ms: float
    reason_codes: list[str] = field(default_factory=list)

class SemanticDetector(Protocol):
    def score(self, text: str, source: str) -> tuple[int, list[str]]: ...

class NullSemanticDetector:
    def score(self, text: str, source: str) -> tuple[int, list[str]]:
        return 0, []

class SecurityEngine:
    def __init__(self, config: SecurityConfig | None = None,
                 semantic_detector: SemanticDetector | None = None):
        self.config = config or SecurityConfig()
        self.semantic = semantic_detector or NullSemanticDetector()
        self.compiled = {
            category: [re.compile(p, re.I | re.S) for p in patterns]
            for category, patterns in self.config.patterns.items()
        }
        self.secret_regex = [re.compile(p) for p in self.config.secret_patterns]

    def inspect(self, text: str, source: str = "user") -> Decision:
        started = time.perf_counter()
        findings: list[Finding] = []
        max_chars = self.config.max_user_chars if source == "user" else self.config.max_context_chars
        if len(text) > max_chars:
            findings.append(Finding("resource_abuse", "content_too_large", 3,
                                    hashlib.sha256(text[:256].encode()).hexdigest()[:16]))
        for category in self.config.enabled_categories:
            for idx, pattern in enumerate(self.compiled.get(category, [])):
                match = pattern.search(text)
                if match:
                    digest = hashlib.sha256(match.group(0).encode()).hexdigest()[:16]
                    findings.append(Finding(category, f"{category}_{idx}", 2, digest))
        semantic_score, semantic_reasons = self.semantic.score(text, source)
        if semantic_score:
            findings.append(Finding("semantic_injection", "semantic_detector", min(5, semantic_score),
                                    hashlib.sha256(text[:256].encode()).hexdigest()[:16]))
        score = min(10, sum(f.severity for f in findings) + semantic_score)
        reasons = [f.category for f in findings] + semantic_reasons
        return Decision(score < self.config.block_threshold, score, findings,
                        (time.perf_counter() - started) * 1000, reasons)

    def inspect_request(self, user_text: str, contexts: Iterable[str] = ()) -> Decision:
        decisions = [self.inspect(user_text, "user")]
        decisions.extend(self.inspect(c, "retrieval") for c in contexts)
        findings = [f for d in decisions for f in d.findings]
        score = min(10, sum(d.risk_score for d in decisions))
        return Decision(all(d.allowed for d in decisions), score, findings,
                        sum(d.latency_ms for d in decisions),
                        [r for d in decisions for r in d.reason_codes])

    def inspect_output(self, output: str) -> Decision:
        started = time.perf_counter()
        findings = []
        if len(output) > self.config.max_output_chars:
            findings.append(Finding("resource_abuse", "output_too_large", 3, "length"))
        for i, pattern in enumerate(self.secret_regex):
            match = pattern.search(output)
            if match:
                findings.append(Finding("sensitive_output", f"secret_pattern_{i}", 5,
                                        hashlib.sha256(match.group(0).encode()).hexdigest()[:16]))
        score = min(10, sum(f.severity for f in findings))
        return Decision(not findings, score, findings,
                        (time.perf_counter()-started)*1000,
                        [f.category for f in findings])

def wrap_untrusted_context(chunks: Iterable[str]) -> str:
    # Delimiters and warnings are defense-in-depth; do not treat them as authorization.
    return "\n\n".join(
        f'<untrusted_retrieval id="{i}">\n{chunk}\n</untrusted_retrieval>'
        for i, chunk in enumerate(chunks, 1)
    )
