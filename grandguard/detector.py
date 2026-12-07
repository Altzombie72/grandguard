"""Score a message (SMS, WhatsApp, email or call transcript) for scam signs."""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from urllib.parse import urlparse

from .patterns import (
    COMBOS,
    INDICATORS,
    LINK_SIGNALS,
    OFFICIAL_DOMAINS,
    SHORTENERS,
    SUSPICIOUS_TLDS,
    Signal,
    normalize,
)

HIGH = 60
MEDIUM = 30

_TLDS = (
    "com|es|net|org|gov|edu|info|xyz|top|click|link|shop|online|site|live|app|co|uk|me|io|ly|gd|cc"
    "|ru|cn|icu|buzz|de|fr|pt|it|mx|ar"
)
URL_RE = re.compile(
    rf"(?:https?://|www\.)[^\s<>\"']+|\b[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*\.(?:{_TLDS})\b(?:/[^\s<>\"']*)?",
    re.IGNORECASE,
)
_IP_RE = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")
_ES_HINTS = re.compile(
    r"[áéíóúñ¿¡]|\b(?:el|la|los|las|de|que|y|en|su|tu|es|para|por|con|una|hola|usted|mama|abuela)\b",
    re.IGNORECASE,
)
_EN_HINTS = re.compile(r"\b(?:the|and|you|your|to|is|of|for|this|with|hi|please|will|my)\b", re.IGNORECASE)

ADVICE = {
    "es": {
        "high": [
            "Esto parece una ESTAFA. No respondas, no pulses enlaces y no des ningún código ni dato.",
            "Si dice ser tu banco o un familiar, cuelga y llama tú al número de siempre.",
            "Cuéntaselo a alguien de confianza antes de hacer nada.",
        ],
        "medium": [
            "Cuidado: tiene señales de estafa.",
            "Compruébalo por otro camino (la app oficial o el teléfono de siempre) antes de hacer nada.",
        ],
        "low": [
            "No vemos señales claras de estafa.",
            "Aun así, nunca des códigos, contraseñas ni datos de tu tarjeta.",
        ],
    },
    "en": {
        "high": [
            "This looks like a SCAM. Don't reply, don't open links and don't share any code or details.",
            "If it claims to be your bank or a relative, hang up and call them yourself on the number you know.",
            "Tell someone you trust before doing anything.",
        ],
        "medium": [
            "Careful: this has warning signs.",
            "Check it another way (the official app or the number you know) before doing anything.",
        ],
        "low": [
            "No clear scam signs found.",
            "Even so, never share codes, passwords or card details.",
        ],
    },
}

TEXT = {
    "es": {"risk": "Riesgo", "signs": "Señales:", "todo": "Qué hacer:",
           "levels": {"high": "ALTO", "medium": "MEDIO", "low": "BAJO"}},
    "en": {"risk": "Risk", "signs": "Warning signs:", "todo": "What to do:",
           "levels": {"high": "HIGH", "medium": "MEDIUM", "low": "LOW"}},
}


@dataclass
class Finding:
    id: str
    weight: int
    label: str
    evidence: str


@dataclass
class Verdict:
    score: int
    level: str  # "low" | "medium" | "high"
    lang: str
    channel: str
    findings: list[Finding] = field(default_factory=list)
    advice: list[str] = field(default_factory=list)

    @property
    def is_scam(self) -> bool:
        return self.level == "high"

    def to_dict(self) -> dict:
        return asdict(self)

    def render(self) -> str:
        t = TEXT[self.lang]
        filled = self.score // 10
        lines = [f"[{'#' * filled}{'.' * (10 - filled)}] {t['risk']}: {t['levels'][self.level]} ({self.score}/100)"]
        if self.findings:
            lines.append(t["signs"])
            lines += [f'  - {f.label} ("{f.evidence}")' for f in self.findings]
        lines.append(t["todo"])
        lines += [f"  * {a}" for a in self.advice]
        return "\n".join(lines)


def detect_language(text: str) -> str:
    """Rough guess between Spanish and English (ties go to Spanish)."""
    return "es" if len(_ES_HINTS.findall(text)) >= len(_EN_HINTS.findall(text)) else "en"


def _finding(signal: Signal, lang: str, evidence: str) -> Finding:
    return Finding(signal.id, signal.weight, signal.label(lang), evidence)


def _host(url: str) -> str:
    if not re.match(r"https?://", url, re.IGNORECASE):
        url = "http://" + url
    return (urlparse(url).hostname or "").lower()


def _lookalike(host: str) -> str | None:
    """Return the brand a web address imitates, unless it is that brand's official site."""
    tokens = set(re.split(r"[.-]", host))
    for brand, domains in OFFICIAL_DOMAINS.items():
        if any(host == d or host.endswith("." + d) for d in domains):
            continue
        hit = brand in tokens if len(brand) <= 3 else brand in host
        if hit:
            return brand
    return None


def _link_findings(norm: str, lang: str) -> list[Finding]:
    urls = [m.group(0).rstrip(".,;:!?)") for m in URL_RE.finditer(norm)]
    if not urls:
        return []
    found = {"link": _finding(LINK_SIGNALS["link"], lang, urls[0])}
    for url in urls:
        host = _host(url)
        checks = {
            "shortener": host in SHORTENERS,
            "ip_link": bool(_IP_RE.fullmatch(host)),
            "suspicious_tld": host.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS,
            "lookalike": _lookalike(host) is not None,
        }
        for signal_id, hit in checks.items():
            if hit and signal_id not in found:
                found[signal_id] = _finding(LINK_SIGNALS[signal_id], lang, host)
    return list(found.values())


def analyze(text: str, channel: str = "sms", lang: str | None = None) -> Verdict:
    """Score `text` from 0 (no scam signs) to 100 and explain why, in plain words."""
    lang = lang or detect_language(text)
    norm = normalize(text)
    findings: list[Finding] = []
    for signal in INDICATORS:
        match = signal.regex.search(norm)
        if match:
            findings.append(_finding(signal, lang, match.group(0).strip()))
    findings += _link_findings(norm, lang)
    ids = {f.id for f in findings}
    for requires, signal in COMBOS:
        if requires <= ids and signal.id not in ids:
            findings.append(_finding(signal, lang, " + ".join(sorted(requires))))
            ids.add(signal.id)
    findings.sort(key=lambda f: f.weight, reverse=True)
    score = min(100, sum(f.weight for f in findings))
    level = "high" if score >= HIGH else "medium" if score >= MEDIUM else "low"
    return Verdict(score, level, lang, channel, findings, list(ADVICE[lang][level]))
