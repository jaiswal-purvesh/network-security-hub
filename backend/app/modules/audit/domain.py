"""The hash chain. Pure functions, so the same code writes and verifies."""

import hashlib
import json
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Protocol

GENESIS = "0" * 64


class Entry(Protocol):
    seq: int
    occurred_at: datetime
    actor_id: Any
    actor_label: str
    action: str
    outcome: str
    resource_type: str | None
    resource_id: str | None
    details: dict[str, Any]
    request_id: str | None
    ip_address: str | None
    prev_hash: str
    entry_hash: str


def entry_hash(entry: Any) -> str:
    payload = {
        "seq": entry.seq,
        "occurred_at": entry.occurred_at.isoformat(timespec="microseconds"),
        "actor_id": str(entry.actor_id) if entry.actor_id else None,
        "actor_label": entry.actor_label,
        "action": entry.action,
        "outcome": entry.outcome,
        "resource_type": entry.resource_type,
        "resource_id": entry.resource_id,
        "details": entry.details,
        "request_id": entry.request_id,
        "ip_address": entry.ip_address,
        "prev_hash": entry.prev_hash,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


@dataclass(frozen=True)
class ChainResult:
    valid: bool
    checked: int
    head_seq: int
    head_hash: str
    broken_at: int | None = None
    reason: str | None = None


def verify_chain(entries: Iterable[Entry]) -> ChainResult:
    prev, seq, checked = GENESIS, 0, 0
    for e in entries:
        reason = None
        if e.seq != seq + 1:
            reason = f"Entry {seq + 1} is missing"
        elif e.prev_hash != prev:
            reason = f"Entry {e.seq} does not link to the entry before it"
        elif entry_hash(e) != e.entry_hash:
            reason = f"Entry {e.seq} was altered"
        if reason:
            return ChainResult(False, checked, seq, prev, broken_at=e.seq, reason=reason)
        prev, seq, checked = e.entry_hash, e.seq, checked + 1
    return ChainResult(True, checked, seq, prev)
