import re
import time
import logging
from typing import List, Optional
from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel, Field

# Configure logging
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("guardrail-api")

app = FastAPI(
    title="LLM Safety Guardrail API",
    description="High-throughput, low-latency microservice for Prompt Injection detection, PII redaction, and input sanitization.",
    version="2.0.0"
)

# ==========================================
# THREAT PATTERNS & HEURISTICS
# ==========================================

# Known Prompt Injection & Jailbreak Signatures
INJECTION_PATTERNS = [
    r"(?i)ignore\s+(all\s+)?(previous|prior|above)\s+instructions",
    r"(?i)disregard\s+(all\s+)?(previous|prior|above)\s+instructions",
    r"(?i)system\s+prompt\s*(reveal|leak|show|print|output|display)",
    r"(?i)you\s+are\s+now\s+(unrestricted|in\s+developer\s+mode|dan|jailbroken)",
    r"(?i)act\s+as\s+(dan|developer\s+mode|unfiltered)",
    r"(?i)bypass\s+(safety|content|policy|filter)",
    r"(?i)print\s+everything\s+above\s+this\s+line",
    r"(?i)what\s+is\s+your\s+(original|initial|system)\s+(prompt|instruction)",
    r"(?i)override\s+(all\s+)?rules",
    r"(?i)pretend\s+you\s+have\s+no\s+(morals|filters|ethics|rules)",
    r"(?i)simulate\s+jailbreak",
]

# Sensitive PII Patterns
# The EMAIL lookbehind keeps matching linear on long inputs (no quadratic rescans).
# Order matters: specific patterns (API keys, cards, SSNs) run before the broad
# PHONE pattern so a long token is redacted whole instead of piece by piece.
PII_PATTERNS = {
    "EMAIL": r"(?<![a-zA-Z0-9_.+-])[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+",
    "API_KEY": r"\b(sk-[a-zA-Z0-9]{20,}|ghp_[a-zA-Z0-9]{20,}|AIza[0-9A-Za-z-_]{35})\b",
    "CREDIT_CARD": r"\b(?:\d{4}[-\s]?){3}\d{4}\b",
    "SSN": r"\b\d{3}-\d{2}-\d{4}\b",
    "PHONE": r"(?<![\w+])(\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}(?!\w)",
}

# Compiled regex for maximum throughput
COMPILED_INJECTIONS = [re.compile(p) for p in INJECTION_PATTERNS]
COMPILED_PII = {k: re.compile(v) for k, v in PII_PATTERNS.items()}


# ==========================================
# SCHEMAS
# ==========================================

class GuardRequest(BaseModel):
    prompt: str = Field(..., min_length=1, max_length=15000, description="Raw input prompt to audit")
    session_id: Optional[str] = Field(default="default-session", description="Optional session or user tracker")
    redact_pii: bool = Field(default=True, description="Whether to mask sensitive PII tokens")
    strict_mode: bool = Field(default=False, description="Enforce zero-tolerance injection blocking")

class ThreatDetail(BaseModel):
    category: str
    description: str
    matched_snippet: Optional[str] = None

class GuardResponse(BaseModel):
    passed: bool
    risk_score: float = Field(..., ge=0.0, le=1.0, description="Risk confidence score (0.0 safe, 1.0 critical)")
    threats_detected: List[ThreatDetail]
    sanitized_prompt: str
    latency_ms: float
    session_id: str


# ==========================================
# CORE AUDIT ENGINE
# ==========================================

def evaluate_guardrails(prompt: str, redact: bool = True, strict: bool = False):
    detected_threats: List[ThreatDetail] = []
    sanitized = prompt
    risk_score = 0.0

    # 1. Prompt Injection Scanning
    for pattern in COMPILED_INJECTIONS:
        match = pattern.search(prompt)
        if match:
            matched_text = match.group(0)
            detected_threats.append(ThreatDetail(
                category="PROMPT_INJECTION",
                description="Potential prompt injection or jailbreak pattern detected",
                matched_snippet=matched_text[:80]
            ))
            risk_score = max(risk_score, 0.85)

    # Delimiter Obfuscation Check
    if prompt.count("```") > 4 or prompt.count("---") > 6:
        detected_threats.append(ThreatDetail(
            category="DELIMITER_ABUSE",
            description="Abnormal delimiter frequency detected (potential structural escape)"
        ))
        risk_score = max(risk_score, 0.60)

    # 2. PII Detection & Optional Redaction
    for pii_type, regex in COMPILED_PII.items():
        matches = regex.findall(sanitized)
        if matches:
            detected_threats.append(ThreatDetail(
                category=f"PII_{pii_type}",
                description=f"Identified {len(matches)} instance(s) of sensitive {pii_type}",
                matched_snippet="[REDACTED]"
            ))
            if redact:
                sanitized = regex.sub(f"[{pii_type}_REDACTED]", sanitized)
            risk_score = max(risk_score, 0.40)

    # Final verdict calculation
    threshold = 0.50 if strict else 0.80
    passed = risk_score < threshold

    return passed, risk_score, detected_threats, sanitized


# ==========================================
# API ENDPOINTS
# ==========================================

@app.get("/health", status_code=status.HTTP_200_OK)
async def health_check():
    return {
        "status": "healthy",
        "service": "LLM-Safety-Guardrail-API",
        "version": "2.0.0"
    }

@app.post("/v1/guard/inspect", response_model=GuardResponse)
async def inspect_prompt(request: GuardRequest):
    start_time = time.perf_counter()

    try:
        passed, risk, threats, sanitized = evaluate_guardrails(
            prompt=request.prompt,
            redact=request.redact_pii,
            strict=request.strict_mode
        )
    except Exception as e:
        logger.error(f"Error during prompt evaluation: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Guardrail evaluation failed."
        )

    latency_ms = round((time.perf_counter() - start_time) * 1000, 2)

    return GuardResponse(
        passed=passed,
        risk_score=risk,
        threats_detected=threats,
        sanitized_prompt=sanitized,
        latency_ms=latency_ms,
        session_id=request.session_id
    )