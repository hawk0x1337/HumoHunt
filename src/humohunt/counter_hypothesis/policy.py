"""Code-owned explanation profiles and symmetric evidence classification."""

from dataclasses import dataclass

from humohunt.hunt_planner.model import Kind, digest
from humohunt.hypothesis.model import Profile

from .model import Category, Proposition, Status


@dataclass(frozen=True)
class Explanation:
    category: Category
    text: str
    requirements: tuple[Kind, ...]


_PROFILES: dict[Profile, tuple[Explanation, Explanation]] = {
    Profile.INTERPRETER: (
        Explanation(
            Category.AUTOMATION,
            "Authorized automation may explain the interpreter activity.",
            ("process_execution", "file_creation"),
        ),
        Explanation(
            Category.ATTRIBUTION,
            "Interpreter activity may be attributed to the wrong execution context.",
            ("process_execution",),
        ),
    ),
    Profile.NETWORK: (
        Explanation(
            Category.APPLICATION,
            "Expected application traffic may explain the observed connections.",
            ("network_activity", "process_execution"),
        ),
        Explanation(
            Category.COINCIDENCE,
            "The process and connection observations may be independent.",
            ("process_execution", "network_activity"),
        ),
    ),
    Profile.ACCESS: (
        Explanation(
            Category.ADMINISTRATION,
            "Diagnostic or endpoint tooling may explain the process access.",
            ("process_access", "process_execution"),
        ),
        Explanation(
            Category.ATTRIBUTION,
            "The observed access may involve a different process instance.",
            ("process_access",),
        ),
    ),
    Profile.AUTH: (
        Explanation(
            Category.APPLICATION,
            "An expected account workflow may explain the authentication activity.",
            ("authentication",),
        ),
        Explanation(
            Category.ATTRIBUTION,
            "Authentication records may represent separate account or session contexts.",
            ("authentication",),
        ),
    ),
    Profile.FILE: (
        Explanation(
            Category.AUTOMATION,
            "A deployment or automated build may explain the file creation.",
            ("file_creation", "process_execution"),
        ),
        Explanation(
            Category.APPLICATION,
            "An expected application write may explain the file creation.",
            ("file_creation",),
        ),
    ),
    Profile.AUDIT: (
        Explanation(
            Category.ADMINISTRATION,
            "A reviewed administrative action may explain the audit event.",
            ("audit_log_clearing", "authentication"),
        ),
        Explanation(
            Category.TELEMETRY,
            "Collection or retention gaps may obscure the context of the audit event.",
            ("audit_log_clearing",),
        ),
    ),
    Profile.BEHAVIOR: (
        Explanation(
            Category.WORKLOAD,
            "A workload change may explain the behavioral observation.",
            ("network_activity", "process_execution", "authentication"),
        ),
        Explanation(
            Category.TELEMETRY,
            "A visibility change may explain the apparent behavioral difference.",
            ("qualified_field_context",),
        ),
    ),
    Profile.BASELINE: (
        Explanation(
            Category.WORKLOAD,
            "A change in expected activity may explain the historical deviation.",
            ("network_activity", "process_execution", "authentication"),
        ),
        Explanation(
            Category.TELEMETRY,
            "A changed sampling or retention window may explain the historical deviation.",
            ("timely_evidence",),
        ),
    ),
    Profile.SEQUENCE: (
        Explanation(
            Category.COINCIDENCE,
            "The temporally associated observations may have independent causes.",
            ("process_execution", "network_activity", "authentication"),
        ),
        Explanation(
            Category.AUTOMATION,
            "A routine workflow may explain the sequence.",
            ("process_execution", "network_activity"),
        ),
    ),
    Profile.INTELLIGENCE: (
        Explanation(
            Category.INTELLIGENCE,
            "Stale, conflicting or shared intelligence may explain the match.",
            ("intelligence_freshness",),
        ),
        Explanation(
            Category.APPLICATION,
            "Legitimate use of shared infrastructure may explain the observation.",
            ("network_activity", "dns_activity"),
        ),
    ),
}


def generate(
    profile: Profile, objective: str, requirements: tuple[Kind, ...]
) -> tuple[Explanation, ...]:
    """Use fixed profile text and keep ordering independent of the original proposition."""
    return tuple(
        sorted(
            (
                Explanation(Category.ORIGINAL, objective, requirements),
                Explanation(
                    Category.MALICIOUS,
                    "Activity in the authorized scope may have a security-relevant cause.",
                    requirements,
                ),
                *_PROFILES[profile],
            ),
            key=lambda item: item.category.value,
        )
    )


def compare(  # noqa: PLR0917
    identity: tuple[str, int],
    explanation: Explanation,
    observed: frozenset[str],
    supporting: frozenset[str],
    contradicting: frozenset[str],
    degraded: bool,
) -> Proposition:
    if supporting and contradicting:
        status, reason = Status.MIXED_EVIDENCE, "qualified_opposing_reviews"
    elif supporting:
        status, reason = Status.SUPPORTED, "qualified_supporting_review"
    elif contradicting:
        status, reason = Status.CONTRADICTED, "qualified_contradictory_review"
    elif degraded:
        status, reason = Status.DEGRADED_CONTEXT, "coverage_limits_discrimination"
    elif observed:
        status, reason = Status.UNRESOLVED, "observations_do_not_discriminate"
    else:
        status, reason = Status.INSUFFICIENT_EVIDENCE, "no_qualified_observations"
    return Proposition(
        id="counter_" + digest([1, *identity, explanation.category]),
        category=explanation.category,
        proposition=explanation.text,
        assessment=status,
        supporting=tuple(sorted(supporting)),
        contradicting=tuple(sorted(contradicting)),
        nondiscriminating=tuple(sorted(observed - supporting - contradicting)),
        required_observations=explanation.requirements,
        rationale=(reason,),
    )
