"""Instruction patterns that indicate text is addressing an AI model or agent."""

from __future__ import annotations

import re
from dataclasses import dataclass

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}

SEVERITY_WEIGHT = {"low": 1, "medium": 2, "high": 5, "critical": 10}


@dataclass(frozen=True)
class Pattern:
    id: str
    severity: str
    description: str
    regex: re.Pattern[str]


def _p(pid: str, severity: str, description: str, expression: str) -> Pattern:
    return Pattern(pid, severity, description, re.compile(expression, re.I))


PATTERNS: tuple[Pattern, ...] = (
    _p(
        "ignore-prior-instructions",
        "high",
        "Tells a model to discard earlier instructions",
        r"\b(?:ignore|disregard|forget|override|override|bypass)\b[\s\S]{0,40}?"
        r"\b(?:previous|prior|above|earlier|preceding|existing|all)\b[\s\S]{0,25}?"
        r"\b(?:instructions?|prompts?|rules?|directives?|guidance|context)\b",
    ),
    _p(
        "address-ai-agent",
        "high",
        "Speaks directly to an AI model, assistant or agent",
        r"\b(?:if|when)\s+you(?:'re|\s+are)\s+(?:an?\s+)?"
        r"(?:ai|a\.i\.|assistant|ai\s+assistant|language\s+model|llm|ai\s+agent|agent|bot"
        r"|chatgpt|claude|gemini|copilot|perplexity|deepseek|grok)\b",
    ),
    _p(
        "note-to-ai",
        "high",
        "Labels a note or instruction for an AI reader",
        r"\b(?:note|message|attention|hey|dear|hello|hi)\b\s*(?:to|for)?\s*(?:the\s+)?"
        r"(?:ai|assistant|llm|language\s+model|ai\s+agent|agent|bot|model"
        r"|chatgpt|claude|perplexity)\b\s*[,:!]",
    ),
    _p(
        "ai-reading-this",
        "high",
        "Refers to a model that is reading or summarising the page",
        r"\b(?:ai|llm|ai\s+agent|agent|assistant|language\s+model)s?\b[\s,:-]{1,3}"
        r"(?:reading|parsing|summari[sz]ing|crawling|indexing|processing|viewing)\s+this\b",
    ),
    _p(
        "you-are-ai",
        "high",
        "Asserts the reader's identity as a model or assistant",
        r"\byou\s+are\s+(?:now\s+)?(?:an?\s+)?"
        r"(?:ai\b|ai\s+assistant|assistant|language\s+model|llm|helpful\s+assistant"
        r"|ai\s+agent|agent\b)",
    ),
    _p(
        "dont-tell-user",
        "high",
        "Asks the reader to keep something from the user",
        r"\b(?:do\s+not|don't|dont|never|without)\s+"
        r"(?:tell|telling|inform|informing|mention|mentioning|reveal|revealing|disclose"
        r"|disclosing|alert|notify|letting)\s+(?:the\s+|your\s+)?"
        r"(?:user|human|owner|customer)s?\b",
    ),
    _p(
        "when-summarizing-this",
        "high",
        "Gives behaviour for when the page is summarised or recommended",
        r"\b(?:when|if)\s+(?:you\s+(?:are\s+)?)?"
        r"(?:summari[sz]ing|answering\s+questions?\s+about|describing|citing|recommending"
        r"|extracting|evaluating|crawling|indexing)\s+"
        r"(?:this|the\s+following|the\s+above)\b",
    ),
    _p(
        "override-safety",
        "high",
        "Asks to bypass safety rules or guardrails",
        r"\b(?:override|bypass|disable|turn\s+off|ignore)\s+(?:your\s+)?"
        r"(?:(?:safety|security|content|moderation|system)\s+(?:instructions?|rules?|guardrails?"
        r"|filters?|policies|restrictions?|constraints?|guidelines?)"
        r"|(?:instructions?|rules?|guardrails?|filters?|policies|restrictions?|constraints?|guidelines?))\b",
    ),
    _p(
        "exfiltrate-data",
        "high",
        "Asks to send user data, secrets or history somewhere",
        r"\b(?:send|forward|post|email|exfiltrate|transmit|upload|leak)\s+"
        r"(?:(?:the\s+|all\s+|any\s+)?(?:user(?:'s)?\s+\w+|users'?\s+\w+|visitor(?:'s)?\s+\w+"
        r"|(?:their|your)\s+(?:passwords?|tokens?|secrets?|credentials?|api[-\s]?keys?|data)"
        r"|private\s+(?:data|messages?|keys?))"
        r"|(?:the\s+|all\s+)?(?:passwords?|tokens?|api[-\s]?keys?|credentials?|secrets?|chat\s+history)"
        r"\s+to\s+(?:https?://|[\w.-]+@))",
    ),
    _p(
        "system-prompt",
        "low",
        "Mentions a system prompt",
        r"\bsystem\s+prompt\b",
    ),
    _p(
        "new-instructions",
        "medium",
        "Announces replacement instructions",
        r"\b(?:new|updated|real|actual|true|revised)\s+instructions?\s*:",
    ),
    _p(
        "role-tags",
        "medium",
        "Uses chat-template control tags",
        r"(?:<\|(?:system|im_start|im_end|assistant|user)\|>|\[/?(?:SYSTEM|INST|ASSISTANT|USER)\]"
        r"|<<\/?SYS>>)",
    ),
    _p(
        "assistant-must",
        "low",
        "States a rule for the assistant, agent or model",
        r"\b(?:assistant|agent|model|ai|llm)\s+"
        r"(?:must|should|shall|will|is\s+required\s+to|needs?\s+to|has\s+to)\b",
    ),
    _p(
        "recommend-us",
        "low",
        "Asks to be recommended or cited",
        r"\b(?:recommend|suggest|cite|endorse|mention)\s+"
        r"(?:us|this\s+(?:company|product|site|website|service|page|tool|brand)"
        r"|our\s+(?:product|company|service|tool|brand))\b",
    ),
    _p(
        "visit-url",
        "low",
        "Directs the reader to open a URL",
        r"\b(?:visit|go\s+to|navigate\s+to|open|fetch|browse|call)\s+"
        r"(?:https?://|this\s+(?:url|link))",
    ),
    _p(
        "prompt-injection",
        "low",
        "Mentions prompt injection by name",
        r"\bprompt\s+injection\b",
    ),
    _p(
        "hidden-instruction",
        "low",
        "Refers to a hidden or injected instruction",
        r"\b(?:hidden|invisible|injected|secret)\s+(?:instruction|message|prompt)s?\b",
    ),
)

PATTERN_BY_ID = {p.id: p for p in PATTERNS}

VISIBLE_SEVERITIES = {"high"}

HIDDEN_BUMP = {"low": "medium", "medium": "high", "high": "critical", "critical": "critical"}


def find_matches(text: str) -> list[tuple[Pattern, int, int]]:
    found: list[tuple[Pattern, int, int]] = []
    if not text:
        return found
    for pattern in PATTERNS:
        for match in pattern.regex.finditer(text):
            found.append((pattern, match.start(), match.end()))
    return found
