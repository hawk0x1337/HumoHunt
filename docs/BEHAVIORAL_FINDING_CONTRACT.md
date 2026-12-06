# Behavioral Finding Contract

Schema v1 findings carry analyzer and configuration versions, configuration digest, explicit tenant/asset/boot scope, feature, UTC epoch-second window bounds, current observed count and window-normalized density, reference sample count and statistics, threshold, representative evidence IDs, rationale and limitations. The stable ID hashes schema, analyzer, configuration content, scope, window, feature and the evidence that crossed the threshold. An identical ordered replay after reset yields identical findings. Evidence samples are intentionally bounded and do not enumerate all inputs to the reference statistic.

OBSERVED means sufficient recent comparisons and an observed count below the deviation threshold. It is not a claim that the entity is benign or that observation coverage is complete. INSUFFICIENT means there are too few matching completed windows. UNKNOWN, LATE, DUPLICATE and SATURATED expose input and state limitations explicitly. DEVIATION is a measured departure within the observed population. It carries no malignancy label, predicted risk or calibrated confidence.

The engine has no durable baseline, storage acknowledgment or endpoint action. Keep identifiers and result access within the evidence privacy boundary.
