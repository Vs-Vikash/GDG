import json, logging, time, uuid
from typing import Any

logger = logging.getLogger("llm_security.audit")

def audit_event(event: str, **fields: Any) -> None:
    # Deliberately do not log raw prompt/context/output by default.
    record = {"event_id": str(uuid.uuid4()), "timestamp": time.time(),
              "event": event, **fields}
    logger.info(json.dumps(record, separators=(",", ":"), sort_keys=True))
