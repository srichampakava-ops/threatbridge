"""Severity per document type. One rule each, written in code so it is the same every time.

The old backend asked the AI to judge HIGH / MEDIUM / LOW from prose criteria. Here the AI reports what
the report says HAPPENED (`outcome`) and how bad the technique is (`severity`); code then makes sure the
severity never goes above what the evidence shows:

  outcome "blocked"             -> at most LOW     (it was stopped, only scanned, or failed)
  outcome "attempted"/"unclear" -> at most MEDIUM  (suspicious, not confirmed to have worked)
  outcome "confirmed"           -> at most HIGH, but only if the report states it directly;
                                   an inferred or self-contradicting claim is capped at MEDIUM
"""

ORDER = ["low", "medium", "high"]
CEILING = {"blocked": "low", "attempted": "medium", "unclear": "medium", "confirmed": "high"}
WHY = {
    "blocked": "the report says it was blocked, failed or was only a scan",
    "attempted": "the report describes an attempt, not a confirmed result",
    "unclear": "the report does not make clear that it succeeded",
    "inferred": "the evidence is inferred, not stated directly",
}


def final_severity(document_type: str, ai_severity: str, evidence_state: str,
                   outcome: str = "unclear") -> tuple[str, bool, str]:
    """Return (severity, is_estimate, note). The note is empty unless code lowered the AI's answer."""
    if document_type == "attack_description":
        return ai_severity, True, ""  # nothing happened yet: the AI estimate is used and marked as an estimate
    if evidence_state == "contradicted":
        # The report disagrees with itself, so neither "blocked" nor "confirmed" can be trusted: never LOW, never HIGH.
        return "medium", False, ("Set to MEDIUM because the report contradicts itself on whether this worked."
                                 if ai_severity != "medium" else "")
    ceiling = CEILING.get(outcome, "medium")
    reason = WHY.get(outcome, WHY["unclear"])
    if outcome == "confirmed" and evidence_state != "stated":
        ceiling, reason = "medium", WHY["inferred"]
    if ORDER.index(ai_severity) > ORDER.index(ceiling):
        return ceiling, False, f"Lowered to {ceiling.upper()} because {reason}."
    return ai_severity, False, ""
