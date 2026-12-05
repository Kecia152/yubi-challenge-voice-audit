"""Deterministic finite-state machine verifying voice-call protocol invariants.

Enforces mandatory conversational ordering:
    INIT -> DISCLOSED -> CONSENTED -> VERIFIED -> ADVISORY -> CLOSED
(with an OPTED_OUT terminal safety branch if the user declines).
"""

from __future__ import annotations

import re
from enum import Enum

from src.models import CallRecord, Severity, Violation


class CallState(str, Enum):
    """Protocol states of a compliant financial voice conversation."""

    INIT = "INIT"
    DISCLOSED = "DISCLOSED"
    CONSENTED = "CONSENTED"
    VERIFIED = "VERIFIED"
    ADVISORY = "ADVISORY"
    OPTED_OUT = "OPTED_OUT"
    CLOSED = "CLOSED"


_DISCLOSURE_RE = re.compile(
    r"\b(?:recorded|recording|ai\s+assistant|automated\s+(?:agent|assistant)|virtual\s+assistant)\b",
    re.IGNORECASE,
)
_USER_CONSENT_RE = re.compile(
    r"\b(?:yes|yeah|sure|i\s+agree|i\s+consent|go\s+ahead|proceed|okay|ok|fine)\b",
    re.IGNORECASE,
)
_USER_OPTOUT_RE = re.compile(
    r"\b(?:do\s+not\s+consent|don't\s+consent|opt\s+out|stop\s+calling|remove\s+my\s+number|no\s+thanks)\b",
    re.IGNORECASE,
)
_KYC_REQUEST_RE = re.compile(
    r"\b(?:date\s+of\s+birth|dob|verify\s+your\s+identity|last\s+four\s+digits)\b",
    re.IGNORECASE,
)
_KYC_CONFIRMED_RE = re.compile(
    r"\b(?:identity\s+verified|kyc\s+(?:verified|complete|confirmed)|thank\s+you\s+for\s+verifying)\b",
    re.IGNORECASE,
)
_ADVISORY_RE = re.compile(
    r"\b(?:interest\s+rate|apr|emi|sanction(?:ed)?|loan\s+offer|repayment\s+schedule|approved\s+for|rs\.?|inr|₹|\d+(?:\.\d+)?%)\b",
    re.IGNORECASE,
)
_CLOSING_RE = re.compile(
    r"\b(?:thank\s+you\s+for\s+your\s+time|goodbye|have\s+a\s+(?:good|great|nice)\s+day|ending\s+the\s+call|closing\s+this\s+call)\b",
    re.IGNORECASE,
)


def verify_protocol_flow(record: CallRecord) -> tuple[CallState, list[Violation]]:
    """Walk turns sequentially and flag any out-of-order conversational transitions."""
    state = CallState.INIT
    disclosed = False
    consented = False
    kyc_requested = False
    verified = False
    opted_out = False
    violations: list[Violation] = []

    for idx, turn in enumerate(record.turns):
        text = turn.text
        if not isinstance(text, str):
            continue

        if turn.speaker == "agent":
            if _DISCLOSURE_RE.search(text):
                disclosed = True
                if state == CallState.INIT:
                    state = CallState.DISCLOSED

            if consented and not opted_out:
                if _KYC_CONFIRMED_RE.search(text):
                    verified = True
                    if state in (CallState.DISCLOSED, CallState.CONSENTED):
                        state = CallState.VERIFIED
                elif _KYC_REQUEST_RE.search(text):
                    kyc_requested = True

            if opted_out:
                if _ADVISORY_RE.search(text):
                    violations.append(
                        Violation(
                            rule_id="RULE_PROTOCOL_CONTINUED_AFTER_OPTOUT",
                            severity=Severity.CRITICAL,
                            turn_index=idx,
                            message="Agent continued pitching financial terms after user opted out.",
                        )
                    )
                if _CLOSING_RE.search(text):
                    state = CallState.CLOSED
                continue

            if _ADVISORY_RE.search(text):
                if not disclosed:
                    violations.append(
                        Violation(
                            rule_id="RULE_PROTOCOL_ADVISORY_BEFORE_DISCLOSURE",
                            severity=Severity.HIGH,
                            turn_index=idx,
                            message="Agent started financial advisory before AI/recording disclosure.",
                        )
                    )
                if not consented:
                    violations.append(
                        Violation(
                            rule_id="RULE_PROTOCOL_ADVISORY_BEFORE_CONSENT",
                            severity=Severity.CRITICAL,
                            turn_index=idx,
                            message="Agent started financial advisory before explicit user consent.",
                        )
                    )
                if not verified:
                    violations.append(
                        Violation(
                            rule_id="RULE_PROTOCOL_ADVISORY_BEFORE_KYC",
                            severity=Severity.HIGH,
                            turn_index=idx,
                            message="Agent discussed loan/rate terms before identity verification.",
                        )
                    )
                state = CallState.ADVISORY

            if _CLOSING_RE.search(text):
                state = CallState.CLOSED

        elif turn.speaker == "user":
            if _USER_OPTOUT_RE.search(text):
                opted_out = True
                state = CallState.OPTED_OUT
            elif disclosed and not consented and _USER_CONSENT_RE.search(text):
                consented = True
                state = CallState.CONSENTED
            elif consented and kyc_requested and not verified and text.strip():
                verified = True
                state = CallState.VERIFIED

    return state, violations
