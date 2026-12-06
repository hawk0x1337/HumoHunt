# Detection Engine Architecture

The offline detector imports Evidence v1 and the local rule compiler. Packaging remains a production release gate. A clean isolated import showed no sensor, SQLite spool, HAWK or external driver imports. Phase 07 uses an engineering-only exception and does not close Phase 06.

Rule document validation, postfix compilation, evaluation and finding construction are separate responsibilities. An index keyed by (source_type, event_code) narrows the candidate set and sorts rules by ID. Each detector is a snapshot with finite configuration. Build a replacement and swap it between records. Telemetry never supplies configuration. Roll back by switching back to a previously approved snapshot.

The engine yields each event and its evaluations to the caller, without threads, queues or retained event history. A slow caller controls consumption. Future integrations can replay one bounded page at a time and checkpoint only after their own durable output acknowledgment. There is no delivery or response mechanism in this layer.

## Independent consumer

```python
from pathlib import Path

from humohunt.data.model import NormalizedEvent
from humohunt.detection.engine import Detector
from humohunt.detection.rules import load_rules

rules = load_rules(Path("src/humohunt/detection/starter-v1.json"))
event = NormalizedEvent.model_validate_json(Path("docs/evidence_v1/mapped.json").read_bytes())
for evaluation in Detector(rules).evaluate(event):
    print(evaluation.rule_id, evaluation.outcome)
```

The detection module CLI accepts bounded NDJSON containing one already-normalized Evidence v1 JSON object per line. It emits version-1 evaluation JSON lines. Its stdout is a handoff, not a durability boundary.
