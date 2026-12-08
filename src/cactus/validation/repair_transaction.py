"""Source-bound repair transactions; no model calls or repair templates."""
from __future__ import annotations

import ast
import hashlib
import json
from typing import Any


def canonical_hash(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False,
                                    separators=(",", ":")).encode()).hexdigest()


def candidate_hash(contract_hash: str, candidates: dict[str, str]) -> str:
    rows = []
    for site_id, code in sorted(candidates.items()):
        try:
            representation = ast.dump(ast.parse(code), include_attributes=False)
        except SyntaxError:
            representation = "invalid:" + code.strip()
        rows.append((site_id, representation))
    return canonical_hash({"contract_hash": contract_hash, "members": rows})


class RepairTransaction:
    """Track revisions, dependency invalidation and bounded progress."""

    def __init__(self, contract: dict[str, Any], *, lookback: int = 2) -> None:
        if lookback < 2:
            raise ValueError("lookback must cover at least two validation rounds")
        self.contract = contract
        self.contract_hash = canonical_hash(contract)
        self.member_ids = tuple(row["site_id"] for row in contract["members"])
        self.candidates: dict[str, str] = {}
        self.pending = set(self.member_ids)
        self.request_history: set[str] = set()
        self.candidate_history: list[str] = []
        self.failure_history: list[set[str]] = []
        self.validations: list[dict[str, Any]] = []
        self.credentials: dict[str, str] = {}
        self.status = "generating"
        self.stop_reason: str | None = None
        self.lookback = lookback
        self.counters = {key: 0 for key in (
            "member_generation_calls", "candidate_generation_calls", "assembled_candidates",
            "correction_rounds", "validation_rounds", "reused_members", "invalidated_credentials",
        )}

    def next_members(self) -> tuple[str, ...]:
        return tuple(sid for sid in self.member_ids if sid in self.pending)

    def record_request(self, payload: dict[str, Any]) -> bool:
        # Callers supply actual protocol/context and sampling values, not IDs
        # or timestamps that differ while the provider problem stays equal.
        payload = dict(payload)
        payload.pop("turn_id", None)
        metadata = dict(payload.get("metadata", {}))
        for key in ("request_timeout_sec", "turn_id", "timestamp"):
            metadata.pop(key, None)
        payload["metadata"] = metadata
        fingerprint = canonical_hash(payload)
        if fingerprint in self.request_history:
            self.stall("equivalent_request")
            return False
        self.request_history.add(fingerprint)
        self.counters["member_generation_calls"] += 1
        return True

    def put_member(self, site_id: str, code: str) -> None:
        if site_id not in self.member_ids:
            raise ValueError("unregistered transaction member")
        changed = (site_id not in self.candidates or
                   candidate_hash(self.contract_hash, {site_id: self.candidates[site_id]}) !=
                   candidate_hash(self.contract_hash, {site_id: code}))
        self.candidates[site_id] = code
        if changed:
            affected = {site_id}
            for row in self.contract["members"]:
                if site_id in row.get("dependencies", []):
                    affected.add(row["site_id"])
            for sid in affected:
                if sid in self.credentials:
                    self.credentials.pop(sid)
                    self.counters["invalidated_credentials"] += 1

    def record_candidate(self) -> bool:
        if set(self.candidates) != set(self.member_ids):
            raise ValueError("incomplete transaction cannot be validated or committed")
        fingerprint = candidate_hash(self.contract_hash, self.candidates)
        self.counters["assembled_candidates"] += 1
        if fingerprint in self.candidate_history:
            self.stall("repeated_candidate_ast")
            return False
        self.candidate_history.append(fingerprint)
        return True

    def record_validation(self, report: dict[str, Any]) -> None:
        self.counters["validation_rounds"] += 1
        self.validations.append(report)
        if report.get("status") not in ("passed", "failed"):
            self.status, self.stop_reason = "design_review", report.get("status", "validator_error")
            return
        failures = report.get("failures", [])
        failed_ids = {sid for failure in failures for sid in failure.get("site_ids", [])}
        # Isolated helper failures explain downstream caller failures. Keep
        # caller code, invalidate its evidence, and recheck the whole closure.
        helper_failures = {sid for failure in failures if len(failure.get("site_ids", [])) == 1
                           for sid in failure["site_ids"]
                           if any(row["site_id"] == sid and row.get("role") == "helper"
                                  for row in self.contract["members"])}
        if report.get("stage") != "structure" and helper_failures:
            failed_ids = helper_failures | {sid for failure in failures
                                          if not (set(failure.get("site_ids", [])) & helper_failures)
                                          for sid in failure.get("site_ids", [])}
        if failures and not failed_ids:
            failed_ids = set(self.member_ids)  # unknown attribution: whole closure
        for row in self.contract["members"]:
            sid = row["site_id"]
            if report.get("stage") != "structure" and sid not in failed_ids and not any(
                    dep in failed_ids for dep in row.get("dependencies", [])):
                code = {key: self.candidates[key] for key in (sid, *row.get("dependencies", []))
                        if key in self.candidates}
                self.credentials[sid] = candidate_hash(self.contract_hash, code)
            elif sid in failed_ids or any(dep in failed_ids for dep in row.get("dependencies", [])):
                self.credentials.pop(sid, None)
        if not failures and report.get("status") == "passed":
            self.pending.clear()
            self.status = "accepted"
            return
        self.pending = failed_ids or set(self.member_ids)
        obligations = {failure.get("obligation_id", failure.get("case", "unknown"))
                       for failure in failures}
        self.failure_history.append(obligations)
        if len(self.failure_history) >= self.lookback and all(
                previous == obligations for previous in self.failure_history[-self.lookback:]):
            # Conservative policy stop, not proof of mathematical nonconvergence.
            self.stall("unchanged_obligations_policy")
        else:
            self.status = "revising"
            self.counters["correction_rounds"] += 1

    def stall(self, reason: str) -> None:
        self.status, self.stop_reason = "stalled", reason

    def member_feedback(self, site_id: str) -> list[dict[str, Any]]:
        """The latest failed obligations for this member, with counterexamples.

        Earlier rejected candidates are retained in evidence, not repeated as
        active instructions after a different failure has been established.
        """
        if not self.validations:
            return []
        return [row for row in self.validations[-1].get("failures", [])
                if site_id in row.get("site_ids", [])]

    def snapshot(self) -> dict[str, Any]:
        return {"contract_hash": self.contract_hash, "status": self.status,
                "stop_reason": self.stop_reason, "pending_members": list(self.next_members()),
                "candidate_history": list(self.candidate_history),
                "failure_history": [sorted(values) for values in self.failure_history],
                "member_hashes": {sid: candidate_hash(self.contract_hash, {sid: code})
                                  for sid, code in self.candidates.items()},
                "behavior_credentials": dict(self.credentials), "counters": dict(self.counters)}
