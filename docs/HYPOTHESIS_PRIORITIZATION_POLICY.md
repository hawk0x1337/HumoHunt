# Investigation prioritization

Priority is an integer ordering heuristic for investigation. It starts with the template impact from 1 to 5. The policy adds a configurable diversity bonus when the candidate has multiple distinct underlying observations and adds one for reviewed intelligence. It subtracts one for unresolved investigation requirements and a configurable penalty for reviewed opposing context. The score is floored at zero. Ties use stable candidate identity. The export carries fixed rationale codes for applied terms.

Repeated matches and multiple findings citing the same observation never add evidence-diversity weight. Several intelligence feeds contribute one reviewed-intelligence adjustment. The verified intelligence snapshot independently handles shared upstream lineage. Qualifications on evidence time, identity and privacy are admission gates rather than numeric confidence bonuses. The heuristic does not express probability, severity or confirmed threat status.
