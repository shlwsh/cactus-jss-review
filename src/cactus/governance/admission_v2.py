"""CACTUS v2 three-valued cross-object admission semantics (Kleene V3 + patch-evaluation witness binding).

Preserves frozen `src/cactus/governance/admission.py` (v1) completely unmodified for
backward-compatible Tier-2 verification receipts.

Three-valued truth lattice:
    REJECT (0) < UNKNOWN (0.5) < ADMIT (1)
with Kleene strong conjunction `u * v = min(u, v)`.

Key v2 mechanisms:
  1. Canonical entity-set 3-state evaluator-image resolution (`evaluate_image_entity_v2`),
     eliminating conservative false rejections from equivalent duplicate contract entries
     while preserving substantive digest-conflict rejection and fail-closed UNKNOWN handling.
  2. Same-task candidate patch -- evaluation witness binding (`evaluate_patch_witness_v2`),
     closing the same-task patch-swap / stale evaluator-cache blind spot (`S09`).
  3. Cohort evidence-supported resolved bounds `[R_min, R_max]` (`cohort_resolved_bounds`).
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time
from typing import Any, Callable, Iterable

from cactus.governance.admission import (
    _billing_admission_errors,
    read_json,
    source_hash,
    valid_evaluator,
    valid_patch,
)
from cactus.governance.canonical import canonical_json
from cactus.governance.schema import validate_session_authorization
from cactus.runner.bundle_validator import validate_bundle

VERDICT_RANK = {"REJECT": 0, "UNKNOWN": 1, "ADMIT": 2}
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

WITNESS_TIER_W0 = "W0_UNWITNESSED"
WITNESS_TIER_W1 = "W1_PATCH_DIGEST_ONLY"
WITNESS_TIER_W2 = "W2_POST_APPLY_TREE"
WITNESS_TIER_W3 = "W3_CUSTODIAN_ANCHORED_JOINT"

APPLY_METHODS = ("git-apply-strict", "git-apply-reject", "gnu-patch-fuzz5")


def kleene_and(verdicts: Iterable[str]) -> str:
    """Kleene strong three-valued conjunction: REJECT < UNKNOWN < ADMIT."""
    items = list(verdicts)
    if not items:
        return "ADMIT"
    worst = min(items, key=lambda v: VERDICT_RANK[v])
    return worst


def cohort_resolved_bounds(records: Iterable[tuple[str, bool | None]]) -> dict[str, Any]:
    """Compute strict monotonic evidence-supported resolved bounds [R_min, R_max] for a cohort.

    Each record is `(verdict3, official_resolved)` where:
      - `verdict3` in {"ADMIT", "UNKNOWN", "REJECT"}
      - `official_resolved` in {True, False, None} (None means outcome itself is unknown)
    """
    rows = list(records)
    n = len(rows)
    r_min = sum(1 for v, y in rows if v == "ADMIT" and y is True)
    unknown_non_zero = sum(1 for v, y in rows if v == "UNKNOWN" and y is not False)
    r_max = r_min + unknown_non_zero
    return {
        "n": n,
        "resolved_lower": r_min,
        "resolved_upper": r_max,
        "rate_lower": (r_min / n) if n else 0.0,
        "rate_upper": (r_max / n) if n else 0.0,
        "interval_width": ((r_max - r_min) / n) if n else 0.0,
        "admitted_count": sum(1 for v, _ in rows if v == "ADMIT"),
        "unknown_count": sum(1 for v, _ in rows if v == "UNKNOWN"),
        "rejected_count": sum(1 for v, _ in rows if v == "REJECT"),
    }


def legacy_rstrip_canonicalize_patch(patch_text: str) -> str:
    """DEPRECATED v3.1 whitespace-stripping canonicalizer (retained only for ambiguity diagnostics).

    WARNING: Stripping trailing spaces/CR on `+`/`-`/` ` hunk body lines causes false
    equivalence on whitespace-sensitive files (e.g., `ABC\\n` vs `ABC \\n`). Never use
    this function alone to admit a patch.
    """
    text = patch_text.replace("\r\n", "\n").replace("\r", "\n")
    lines = [ln.rstrip(" \t") for ln in text.split("\n")]
    start = 0
    while start < len(lines) and (lines[start] == "" or lines[start].startswith("#")):
        start += 1
    lines = lines[start:]
    while lines and lines[-1] == "":
        lines.pop()
    return "\n".join(lines) + "\n"


def legacy_rstrip_patch_sha256(patch_text: str) -> str:
    return hashlib.sha256(legacy_rstrip_canonicalize_patch(patch_text).encode("utf-8")).hexdigest()


def normalize_patch_transport(patch_text: str) -> str:
    """Content-preserving transport normalizer for unified diffs (R7-hardened).

    Strips ONLY leading non-diff preamble comment/blank lines before the first
    `diff --git ` header and trailing blank lines outside hunks. Preserves EVERY
    byte of `+`, `-`, and ` ` hunk payload lines, including trailing spaces, tabs,
    and carriage returns (`\\r`), eliminating false equivalence on whitespace-sensitive edits.
    """
    raw_lines = patch_text.split("\n")
    # Strip leading blank or `#` preamble lines before `diff --git `
    start = 0
    while start < len(raw_lines):
        stripped = raw_lines[start].rstrip("\r")
        if stripped == "" or stripped.startswith("#"):
            start += 1
        else:
            break
    lines = raw_lines[start:]
    # Strip trailing empty transport lines after the last non-empty hunk/diff line
    while lines and lines[-1].rstrip("\r") == "":
        lines.pop()
    # Normalize CRLF ONLY on diff metadata headers (never on hunk payload lines starting with +, -, space)
    out: list[str] = []
    in_hunk = False
    for ln in lines:
        no_cr = ln.rstrip("\r")
        if no_cr.startswith("diff --git "):
            in_hunk = False
            out.append(no_cr)
        elif not in_hunk and no_cr.startswith(("index ", "--- ", "+++ ", "new file ", "deleted file ", "old mode ", "new mode ", "similarity ", "rename ")):
            out.append(no_cr)
        elif no_cr.startswith("@@ "):
            in_hunk = True
            out.append(no_cr)
        else:
            # Hunk body line: preserve exact bytes including trailing spaces and \r!
            out.append(ln)
    return "\n".join(out) + "\n"


def canonicalize_patch(patch_text: str) -> str:
    """R7-hardened content-preserving canonicalizer (alias for `normalize_patch_transport`)."""
    return normalize_patch_transport(patch_text)


def canonical_patch_sha256(patch_text: str) -> str:
    return hashlib.sha256(normalize_patch_transport(patch_text).encode("utf-8")).hexdigest()


def hash_file_tree(tree: dict[str, bytes]) -> str:
    """Deterministic SHA-256 over a frozen mapping of relative path -> exact file bytes."""
    h = hashlib.sha256()
    for rel_path in sorted(tree):
        data = tree[rel_path]
        h.update(rel_path.encode("utf-8"))
        h.update(b"\x00")
        h.update(str(len(data)).encode("ascii"))
        h.update(b"\x00")
        h.update(data)
        h.update(b"\x00")
    return h.hexdigest()


def apply_patch_to_base_tree(
    base_tree: dict[str, bytes],
    patch_text: str,
    *,
    apply_config: tuple[str, ...] = ("--whitespace=nowarn",),
) -> dict[str, Any]:
    """Independently apply `patch_text` onto a frozen `base_tree` via `git apply` and hash the resulting tree."""
    base_sha = hash_file_tree(base_tree)
    with tempfile.TemporaryDirectory(prefix="cactus_patch_apply_") as tmp:
        root = Path(tmp)
        subprocess.run(["git", "init", "-q"], cwd=root, check=True, capture_output=True)
        for rel, content in sorted(base_tree.items()):
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(content)
        patch_file = root / ".candidate.patch"
        patch_file.write_bytes(patch_text.encode("utf-8"))
        res = subprocess.run(
            ["git", "apply", *apply_config, str(patch_file)],
            cwd=root,
            capture_output=True,
        )
        patch_file.unlink(missing_ok=True)
        if res.returncode != 0:
            return {
                "applied": False,
                "base_tree_sha256": base_sha,
                "apply_config": list(apply_config),
                "post_apply_tree_sha256": None,
                "stderr": res.stderr.decode("utf-8", errors="replace").strip(),
            }
        post_tree: dict[str, bytes] = {}
        for child in sorted(root.rglob("*")):
            if child.is_file() and ".git" not in child.parts:
                post_tree[child.relative_to(root).as_posix()] = child.read_bytes()
        return {
            "applied": True,
            "base_tree_sha256": base_sha,
            "apply_config": list(apply_config),
            "post_apply_tree_sha256": hash_file_tree(post_tree),
            "stderr": res.stderr.decode("utf-8", errors="replace").strip(),
        }


def build_joint_witness_record(
    *,
    task_id: str,
    base_tree_sha256: str | None,
    apply_config: list[str] | tuple[str, ...],
    raw_patch_sha256: str,
    transport_patch_sha256: str,
    post_apply_tree_sha256: str | None,
    report_sha256: str | None,
    legacy_rstrip_sha256: str | None = None,
    witness_origin: str = "evaluator_wrapper_joint_witness",
) -> dict[str, Any]:
    """Construct a joint evaluator witness binding base tree, apply config, patch bytes, post-apply tree, and report."""
    core = {
        "schema_version": "2.0",
        "task_id": task_id,
        "base_tree_sha256": base_tree_sha256,
        "apply_config": list(apply_config),
        "raw_patch_sha256": raw_patch_sha256.lower(),
        "canonical_patch_sha256": transport_patch_sha256.lower(),
        "transport_patch_sha256": transport_patch_sha256.lower(),
        "post_apply_tree_sha256": post_apply_tree_sha256.lower() if post_apply_tree_sha256 else None,
        "report_sha256": report_sha256.lower() if report_sha256 else None,
        "witness_origin": witness_origin,
    }
    if legacy_rstrip_sha256 is not None:
        core["legacy_rstrip_patch_sha256"] = legacy_rstrip_sha256.lower()
    joint_sha = hashlib.sha256(canonical_json(core).encode("utf-8")).hexdigest()
    return {**core, "joint_witness_sha256": joint_sha}


def _normalize_posix_entry(rel_path: str, entry: bytes | dict[str, Any] | tuple[str, str, bytes]) -> tuple[str, str, bytes]:
    """Normalize a tree entry into `(posix_mode_octal, entry_kind, payload_bytes)`."""
    if isinstance(entry, bytes):
        return ("100644", "file", entry)
    if isinstance(entry, tuple) and len(entry) == 3:
        mode, kind, data = entry
        if not isinstance(data, bytes):
            raise TypeError(f"POSIX tree entry payload for {rel_path} must be bytes")
        return (str(mode), str(kind), data)
    if isinstance(entry, dict):
        kind = str(entry.get("kind", "file"))
        default_mode = "120000" if kind == "symlink" else "100644"
        mode = str(entry.get("mode", default_mode))
        raw = entry.get("content", b"")
        if isinstance(raw, str):
            raw = raw.encode("utf-8")
        if not isinstance(raw, bytes):
            raise TypeError(f"POSIX tree entry content for {rel_path} must be bytes or str")
        return (mode, kind, raw)
    raise TypeError(f"Unsupported POSIX tree entry type for {rel_path}: {type(entry)!r}")


def hash_posix_file_tree(
    tree: dict[str, bytes | dict[str, Any] | tuple[str, str, bytes]],
) -> str:
    """Deterministic POSIX mode-aware SHA-256 over `(rel_path, posix_mode_octal, entry_kind, byte_len, payload)`.

    Distinguishes `100644` regular files, `100755` executable scripts, and `120000` symlinks.
    Plain `bytes` values are accepted via a backward-compatible adapter (`100644`, `file`).
    """
    h = hashlib.sha256()
    for rel_path in sorted(tree):
        mode, kind, payload = _normalize_posix_entry(rel_path, tree[rel_path])
        h.update(rel_path.encode("utf-8"))
        h.update(b"\x00")
        h.update(mode.encode("ascii"))
        h.update(b"\x00")
        h.update(kind.encode("ascii"))
        h.update(b"\x00")
        h.update(str(len(payload)).encode("ascii"))
        h.update(b"\x00")
        h.update(payload)
        h.update(b"\x00")
    return h.hexdigest()


def snapshot_posix_directory(
    root: Path,
    *,
    exclude_dirs: tuple[str, ...] = (".git", "__pycache__"),
) -> dict[str, dict[str, Any]]:
    """Snapshot a working directory into a POSIX mode-aware entry map (files + symlinks)."""
    entries: dict[str, dict[str, Any]] = {}
    excluded = set(exclude_dirs)
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in excluded)
        base = Path(dirpath)
        for name in sorted(filenames):
            full = base / name
            rel = full.relative_to(root).as_posix()
            st = os.lstat(full)
            if stat.S_ISLNK(st.st_mode):
                target = os.readlink(full).encode("utf-8")
                entries[rel] = {"mode": "120000", "kind": "symlink", "content": target}
            elif stat.S_ISREG(st.st_mode):
                mode = "100755" if (st.st_mode & 0o111) else "100644"
                entries[rel] = {"mode": mode, "kind": "file", "content": full.read_bytes()}
        for dname in list(dirnames):
            full_d = base / dname
            st_d = os.lstat(full_d)
            if stat.S_ISLNK(st_d.st_mode):
                rel = full_d.relative_to(root).as_posix()
                target = os.readlink(full_d).encode("utf-8")
                entries[rel] = {"mode": "120000", "kind": "symlink", "content": target}
                dirnames.remove(dname)
    return entries


def extract_diff_touched_paths(patch_text: str) -> list[str]:
    """Extract sorted unique repository-relative paths modified by a unified diff."""
    paths: set[str] = set()
    for line in patch_text.splitlines():
        m = re.match(r"^diff --git a/(.+?) b/(.+?)\s*$", line)
        if m:
            a_path, b_path = m.group(1), m.group(2)
            if a_path != "/dev/null":
                paths.add(a_path)
            if b_path != "/dev/null":
                paths.add(b_path)
            continue
        if line.startswith("+++ b/"):
            p = line[6:].strip()
            if p and p != "/dev/null":
                paths.add(p)
        elif line.startswith("--- a/"):
            p = line[6:].strip()
            if p and p != "/dev/null":
                paths.add(p)
    return sorted(paths)


def _materialize_posix_tree(
    root: Path,
    tree: dict[str, bytes | dict[str, Any] | tuple[str, str, bytes]],
) -> None:
    """Materialize a POSIX tree (files with 100644/100755 modes and 120000 symlinks) on disk."""
    for rel_path in sorted(tree):
        mode, kind, payload = _normalize_posix_entry(rel_path, tree[rel_path])
        dest = root / rel_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.exists() or dest.is_symlink():
            dest.unlink()
        if kind == "symlink" or mode == "120000":
            os.symlink(payload.decode("utf-8"), dest)
        else:
            dest.write_bytes(payload)
            os.chmod(dest, 0o755 if mode == "100755" else 0o644)


def apply_three_stage_transition(
    base_tree: dict[str, bytes | dict[str, Any] | tuple[str, str, bytes]],
    cand_patch: str,
    *,
    apply_method: str = "git-apply-strict",
    test_patch: str | None = None,
    test_overlay_paths: list[str] | tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Execute and hash the three-stage container state transition T_base -> T_cand -> T_eval.

    Stages:
      1. T_base: POSIX mode-aware snapshot of base repository tree.
      2. T_cand = apply(T_base, p_cand, mu): applies `cand_patch` via `apply_method` in
         {"git-apply-strict", "git-apply-reject", "gnu-patch-fuzz5"}.
      3. T_eval = overlay(T_cand, p_test): resets `test_overlay_paths` (or paths in `test_patch`)
         to T_base and applies `test_patch`, computing `test_overlay_intersection`
         (Delta_test_overlay = touched(p_cand) intersect touched(p_test)).
    """
    if apply_method not in APPLY_METHODS:
        raise ValueError(f"Unsupported apply_method: {apply_method!r}; expected one of {APPLY_METHODS}")

    cand_touched = extract_diff_touched_paths(cand_patch)
    derived_test_paths = sorted(
        set(test_overlay_paths or ())
        | (set(extract_diff_touched_paths(test_patch)) if test_patch else set())
    )
    overlay_intersection = sorted(set(cand_touched) & set(derived_test_paths))

    with tempfile.TemporaryDirectory(prefix="cactus_v3_transition_") as tmp:
        root = Path(tmp)
        subprocess.run(["git", "init", "-q"], cwd=root, check=True, capture_output=True)
        subprocess.run(["git", "config", "core.fileMode", "true"], cwd=root, check=True, capture_output=True)
        _materialize_posix_tree(root, base_tree)
        base_snap = snapshot_posix_directory(root)
        base_sha = hash_posix_file_tree(base_snap)

        patch_file = root / ".candidate.patch"
        patch_file.write_bytes(cand_patch.encode("utf-8"))
        if apply_method == "git-apply-strict":
            cmd = ["git", "apply", "--whitespace=nowarn", str(patch_file)]
            apply_cfg = ["--whitespace=nowarn"]
        elif apply_method == "git-apply-reject":
            cmd = ["git", "apply", "--reject", "--whitespace=nowarn", str(patch_file)]
            apply_cfg = ["--reject", "--whitespace=nowarn"]
        else:
            cmd = ["patch", "--batch", "--fuzz=5", "-p1", "-i", str(patch_file)]
            apply_cfg = ["--batch", "--fuzz=5", "-p1"]

        res = subprocess.run(cmd, cwd=root, capture_output=True)
        patch_file.unlink(missing_ok=True)
        stderr_cand = res.stderr.decode("utf-8", errors="replace").strip()

        # Remove transient .orig/.rej files from gnu-patch / git-apply --reject before hashing
        had_rejects = False
        for extra in list(root.rglob("*.rej")) + list(root.rglob("*.orig")):
            if ".git" not in extra.parts:
                if extra.suffix == ".rej":
                    had_rejects = True
                extra.unlink(missing_ok=True)

        if res.returncode != 0 or had_rejects:
            return {
                "applied": False,
                "apply_method": apply_method,
                "apply_config": apply_cfg,
                "posix_mode_aware": True,
                "base_tree_sha256": base_sha,
                "cand_tree_sha256": None,
                "eval_tree_sha256": None,
                "cand_touched_paths": cand_touched,
                "test_overlay_paths": derived_test_paths,
                "test_overlay_intersection": overlay_intersection,
                "stderr": stderr_cand,
            }

        cand_snap = snapshot_posix_directory(root)
        cand_sha = hash_posix_file_tree(cand_snap)

        # Stage 2: official test overlay (reset test paths to base_tree, then apply test_patch)
        if derived_test_paths:
            for tpath in derived_test_paths:
                dest = root / tpath
                if tpath in base_tree:
                    _materialize_posix_tree(root, {tpath: base_tree[tpath]})
                elif dest.exists() or dest.is_symlink():
                    dest.unlink()
        if test_patch:
            tfile = root / ".test_overlay.patch"
            tfile.write_bytes(test_patch.encode("utf-8"))
            tres = subprocess.run(
                ["git", "apply", "--whitespace=nowarn", str(tfile)],
                cwd=root,
                capture_output=True,
            )
            tfile.unlink(missing_ok=True)
            if tres.returncode != 0:
                return {
                    "applied": False,
                    "apply_method": apply_method,
                    "apply_config": apply_cfg,
                    "posix_mode_aware": True,
                    "base_tree_sha256": base_sha,
                    "cand_tree_sha256": cand_sha,
                    "eval_tree_sha256": None,
                    "cand_touched_paths": cand_touched,
                    "test_overlay_paths": derived_test_paths,
                    "test_overlay_intersection": overlay_intersection,
                    "stderr": tres.stderr.decode("utf-8", errors="replace").strip(),
                }

        eval_snap = snapshot_posix_directory(root)
        eval_sha = hash_posix_file_tree(eval_snap)

        return {
            "applied": True,
            "apply_method": apply_method,
            "apply_config": apply_cfg,
            "posix_mode_aware": True,
            "base_tree_sha256": base_sha,
            "cand_tree_sha256": cand_sha,
            "eval_tree_sha256": eval_sha,
            "cand_touched_paths": cand_touched,
            "test_overlay_paths": derived_test_paths,
            "test_overlay_intersection": overlay_intersection,
            "stderr": stderr_cand,
        }


def build_three_stage_witness_v3(
    *,
    task_id: str,
    base_tree_sha256: str,
    apply_method: str,
    apply_config: list[str] | tuple[str, ...],
    raw_patch_sha256: str,
    transport_patch_sha256: str,
    cand_tree_sha256: str,
    eval_tree_sha256: str,
    test_overlay_paths: list[str] | tuple[str, ...] = (),
    test_overlay_intersection: list[str] | tuple[str, ...] = (),
    report_sha256: str | None = None,
    posix_mode_aware: bool = True,
    legacy_rstrip_sha256: str | None = None,
    witness_tier: str = WITNESS_TIER_W2,
    witness_origin: str = "cactus_three_stage_witness_v3",
) -> dict[str, Any]:
    """Construct a schema v3.0 three-stage container state-transition witness record."""
    core: dict[str, Any] = {
        "schema_version": "3.0",
        "task_id": task_id,
        "posix_mode_aware": bool(posix_mode_aware),
        "base_tree_sha256": base_tree_sha256.lower(),
        "apply_method": apply_method,
        "apply_config": list(apply_config),
        "raw_patch_sha256": raw_patch_sha256.lower(),
        "canonical_patch_sha256": transport_patch_sha256.lower(),
        "transport_patch_sha256": transport_patch_sha256.lower(),
        "cand_tree_sha256": cand_tree_sha256.lower(),
        "post_apply_tree_sha256": cand_tree_sha256.lower(),
        "eval_tree_sha256": eval_tree_sha256.lower(),
        "test_overlay_paths": sorted(set(test_overlay_paths)),
        "test_overlay_intersection": sorted(set(test_overlay_intersection)),
        "report_sha256": report_sha256.lower() if report_sha256 else None,
        "witness_tier": witness_tier,
        "witness_origin": witness_origin,
    }
    if legacy_rstrip_sha256 is not None:
        core["legacy_rstrip_patch_sha256"] = legacy_rstrip_sha256.lower()
    joint_sha = hashlib.sha256(canonical_json(core).encode("utf-8")).hexdigest()
    return {**core, "joint_witness_sha256": joint_sha}


def extract_task_patch(bundle: Path, task_id: str) -> str | None:
    try:
        records = [
            json.loads(line)
            for line in (bundle / "raw/prediction.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
    except (OSError, json.JSONDecodeError):
        return None
    matched = [r for r in records if isinstance(r, dict) and r.get("instance_id") == task_id]
    if len(matched) != 1 or not isinstance(matched[0].get("model_patch"), str):
        return None
    return matched[0]["model_patch"]


def evaluate_image_entity_v2(
    task_id: str,
    observed_image: str | None,
    contract_images: dict[str, Any] | list[dict[str, Any]],
) -> dict[str, Any]:
    """Three-state canonical entity-set projection for evaluator image binding."""
    if not isinstance(task_id, str) or not task_id or not isinstance(observed_image, str) or not observed_image.strip():
        return {
            "verdict3": "UNKNOWN",
            "reason": "insufficient_image_evidence",
            "audit_note": "missing_observed_evaluator_image",
            "raw_match_count": 0,
            "unique_entity_count": 0,
        }

    entries = list(contract_images.values()) if isinstance(contract_images, dict) else list(contract_images)
    suffix = "." + task_id.replace("__", "_1776_").lower()
    matched = [img for img in entries if isinstance(img, dict) and str(img.get("repository", "")).lower().endswith(suffix)]
    if not matched:
        return {
            "verdict3": "UNKNOWN",
            "reason": "insufficient_image_evidence",
            "audit_note": "no_contract_image_entry_for_task",
            "raw_match_count": 0,
            "unique_entity_count": 0,
        }

    unique_entities: set[tuple[str, str]] = set()
    for img in matched:
        repo = str(img.get("repository", "")).strip().lower()
        digest = str(img.get("digest", "")).strip().lower()
        if not repo or not DIGEST_RE.match(digest):
            return {
                "verdict3": "UNKNOWN",
                "reason": "insufficient_image_evidence",
                "audit_note": "malformed_contract_image_digest",
                "raw_match_count": len(matched),
                "unique_entity_count": len(unique_entities),
            }
        unique_entities.add((repo, digest))

    if len(unique_entities) > 1:
        return {
            "verdict3": "REJECT",
            "reason": "conflicting_contract_image_digests",
            "audit_note": f"distinct_contract_entities={len(unique_entities)}",
            "raw_match_count": len(matched),
            "unique_entity_count": len(unique_entities),
        }

    only_repo, only_digest = next(iter(unique_entities))
    if observed_image.strip().lower() != f"{only_repo}@{only_digest}":
        return {
            "verdict3": "REJECT",
            "reason": "evaluator_image_digest_mismatch",
            "audit_note": "observed_image_differs_from_contract_entity",
            "raw_match_count": len(matched),
            "unique_entity_count": 1,
        }

    note = (
        f"equivalent_duplicate_image_declarations(raw_count={len(matched)},unique_count=1)"
        if len(matched) > 1
        else "unique_image_declaration_match"
    )
    return {
        "verdict3": "ADMIT",
        "reason": None,
        "audit_note": note,
        "raw_match_count": len(matched),
        "unique_entity_count": 1,
    }


def evaluate_patch_witness_v2(
    bundle: Path,
    task_id: str,
    report: dict[str, Any],
    *,
    strict_witness: bool = True,
    require_tree_witness: bool = False,
    external_witness_sha256: str | None = None,
    candidate_post_apply_tree_sha256: str | None = None,
    candidate_base_tree_sha256: str | None = None,
    candidate_apply_method: str | None = None,
    candidate_eval_tree_sha256: str | None = None,
    base_tree: dict[str, Any] | None = None,
    apply_config: tuple[str, ...] = ("--whitespace=nowarn",),
    apply_method: str | None = None,
    test_patch: str | None = None,
    test_overlay_paths: list[str] | tuple[str, ...] | None = None,
    report_sha256: str | None = None,
) -> dict[str, Any]:
    """Bind candidate patch, three-stage container state transition, and evaluation report to a joint witness.

    Witness Assurance Tiers:
      - `W0_UNWITNESSED`: no witness present.
      - `W1_PATCH_DIGEST_ONLY`: transport/raw patch digest match only (no verified post-apply tree).
        Under `require_tree_witness=True` (`strict_tree`), returns `UNKNOWN(patch_only_witness_leaves_tree_open)`;
        under `require_tree_witness=False` (`strict_patch`), returns `ADMIT` with audit note
        `PATCH_IDENTITY_ONLY_NO_TREE_LINK`.
      - `W2_POST_APPLY_TREE`: verified post-apply tree (`cand_tree_sha256` / `post_apply_tree_sha256`),
        and when present, verified `base_tree_sha256`, `apply_method`, `eval_tree_sha256`, and `report_sha256`.
      - `W3_CUSTODIAN_ANCHORED_JOINT`: `W2` verified against an independent external custodian anchor.
    """
    patch_text = extract_task_patch(bundle, task_id)
    if patch_text is None:
        return {
            "verdict3": "REJECT",
            "reason": "no_valid_prediction_patch",
            "witness_status": "MISSING_CANDIDATE_PATCH",
            "witness_tier": WITNESS_TIER_W0,
            "audit_note": None,
            "candidate_canonical_sha256": None,
            "candidate_raw_sha256": None,
            "candidate_post_apply_tree_sha256": None,
            "candidate_eval_tree_sha256": None,
            "witness_sha256": None,
            "witness_joint_sha256": None,
        }

    cand_transport = canonical_patch_sha256(patch_text)
    cand_raw = hashlib.sha256(patch_text.encode("utf-8")).hexdigest()
    cand_legacy_rstrip = legacy_rstrip_patch_sha256(patch_text)

    # Peek at witness file early to determine whether POSIX mode-aware three-stage hashing is requested.
    witness_raw: str | None = None
    witness_transport: str | None = None
    witness_base_tree: str | None = None
    witness_apply_method: str | None = None
    witness_post_tree: str | None = None
    witness_eval_tree: str | None = None
    witness_report_sha: str | None = None
    witness_legacy_rstrip: str | None = None
    witness_joint_sha: str | None = None
    witness_posix_mode_aware: bool = False
    witness_test_overlay_intersection: list[str] = []
    witness_source: str | None = None

    witness_file = bundle / "witness/patch_witness.json"
    if not witness_file.is_file():
        witness_file = bundle / "evaluation/patch_witness.json"
    wobj: dict[str, Any] | None = None
    if witness_file.is_file():
        try:
            wobj = read_json(witness_file)
            witness_posix_mode_aware = bool(wobj.get("posix_mode_aware"))
        except (OSError, ValueError):
            return {
                "verdict3": "REJECT",
                "reason": "patch_evaluation_witness_mismatch",
                "witness_status": "MALFORMED_WITNESS_FILE",
                "witness_tier": WITNESS_TIER_W0,
                "audit_note": None,
                "candidate_canonical_sha256": cand_transport,
                "candidate_raw_sha256": cand_raw,
                "candidate_post_apply_tree_sha256": candidate_post_apply_tree_sha256,
                "candidate_eval_tree_sha256": candidate_eval_tree_sha256,
                "witness_sha256": None,
                "witness_joint_sha256": None,
            }

    # Determine candidate post-apply / eval tree hashes if base_tree is provided.
    use_three_stage = bool(
        witness_posix_mode_aware
        or apply_method is not None
        or test_patch is not None
        or test_overlay_paths is not None
        or (base_tree is not None and any(not isinstance(v, bytes) for v in base_tree.values()))
    )
    cand_base_tree = candidate_base_tree_sha256.lower() if candidate_base_tree_sha256 else None
    cand_apply_method = candidate_apply_method or apply_method
    cand_eval_tree = candidate_eval_tree_sha256.lower() if candidate_eval_tree_sha256 else None

    if candidate_post_apply_tree_sha256 is None and base_tree is not None:
        if use_three_stage:
            eff_method = cand_apply_method or "git-apply-strict"
            t_res = apply_three_stage_transition(
                base_tree,
                patch_text,
                apply_method=eff_method,
                test_patch=test_patch,
                test_overlay_paths=test_overlay_paths,
            )
            if not t_res["applied"]:
                return {
                    "verdict3": "REJECT",
                    "reason": "candidate_patch_apply_failed",
                    "witness_status": "CANDIDATE_PATCH_APPLY_FAILED",
                    "witness_tier": WITNESS_TIER_W0,
                    "audit_note": None,
                    "candidate_canonical_sha256": cand_transport,
                    "candidate_raw_sha256": cand_raw,
                    "candidate_post_apply_tree_sha256": None,
                    "candidate_eval_tree_sha256": None,
                    "witness_sha256": None,
                    "witness_joint_sha256": None,
                }
            cand_base_tree = cand_base_tree or t_res["base_tree_sha256"]
            cand_apply_method = eff_method
            candidate_post_apply_tree_sha256 = t_res["cand_tree_sha256"]
            cand_eval_tree = cand_eval_tree or t_res["eval_tree_sha256"]
        else:
            apply_res = apply_patch_to_base_tree(base_tree, patch_text, apply_config=apply_config)
            if not apply_res["applied"]:
                return {
                    "verdict3": "REJECT",
                    "reason": "candidate_patch_apply_failed",
                    "witness_status": "CANDIDATE_PATCH_APPLY_FAILED",
                    "witness_tier": WITNESS_TIER_W0,
                    "audit_note": None,
                    "candidate_canonical_sha256": cand_transport,
                    "candidate_raw_sha256": cand_raw,
                    "candidate_post_apply_tree_sha256": None,
                    "candidate_eval_tree_sha256": None,
                    "witness_sha256": None,
                    "witness_joint_sha256": None,
                }
            cand_base_tree = cand_base_tree or apply_res["base_tree_sha256"]
            candidate_post_apply_tree_sha256 = apply_res["post_apply_tree_sha256"]

    cand_post_tree = candidate_post_apply_tree_sha256.lower() if candidate_post_apply_tree_sha256 else None

    ext_anchor: str | None = None
    if external_witness_sha256 is not None:
        cleaned_ext = external_witness_sha256.strip().lower()
        if not HEX64_RE.match(cleaned_ext):
            return {
                "verdict3": "REJECT",
                "reason": "witness_anchor_mismatch",
                "witness_status": "MALFORMED_EXTERNAL_ANCHOR",
                "witness_tier": WITNESS_TIER_W0,
                "audit_note": None,
                "candidate_canonical_sha256": cand_transport,
                "candidate_raw_sha256": cand_raw,
                "candidate_post_apply_tree_sha256": cand_post_tree,
                "candidate_eval_tree_sha256": cand_eval_tree,
                "witness_sha256": cleaned_ext,
                "witness_joint_sha256": None,
            }
        ext_anchor = cleaned_ext

    if wobj is not None:
        if wobj.get("task_id") and wobj.get("task_id") != task_id:
            return {
                "verdict3": "REJECT",
                "reason": "patch_evaluation_witness_mismatch",
                "witness_status": "WITNESS_TASK_ID_MISMATCH",
                "witness_tier": WITNESS_TIER_W0,
                "audit_note": None,
                "candidate_canonical_sha256": cand_transport,
                "candidate_raw_sha256": cand_raw,
                "candidate_post_apply_tree_sha256": cand_post_tree,
                "candidate_eval_tree_sha256": cand_eval_tree,
                "witness_sha256": str(wobj.get("transport_patch_sha256") or wobj.get("canonical_patch_sha256") or ""),
                "witness_joint_sha256": wobj.get("joint_witness_sha256"),
            }
        if isinstance(wobj.get("joint_witness_sha256"), str):
            claimed_joint = wobj["joint_witness_sha256"].strip().lower()
            core_obj = {k: v for k, v in wobj.items() if k != "joint_witness_sha256"}
            recomputed_joint = hashlib.sha256(canonical_json(core_obj).encode("utf-8")).hexdigest()
            if not HEX64_RE.match(claimed_joint) or claimed_joint != recomputed_joint:
                return {
                    "verdict3": "REJECT",
                    "reason": "witness_anchor_mismatch",
                    "witness_status": "MALFORMED_JOINT_WITNESS",
                    "witness_tier": WITNESS_TIER_W0,
                    "audit_note": None,
                    "candidate_canonical_sha256": cand_transport,
                    "candidate_raw_sha256": cand_raw,
                    "candidate_post_apply_tree_sha256": cand_post_tree,
                    "candidate_eval_tree_sha256": cand_eval_tree,
                    "witness_sha256": None,
                    "witness_joint_sha256": claimed_joint,
                }
            witness_joint_sha = claimed_joint
        if isinstance(wobj.get("apply_method"), str) and wobj["apply_method"].strip():
            witness_apply_method = wobj["apply_method"].strip()
        if isinstance(wobj.get("test_overlay_intersection"), list):
            witness_test_overlay_intersection = [str(x) for x in wobj["test_overlay_intersection"]]
        for field_name, target in (
            ("base_tree_sha256", "base_tree"),
            ("raw_patch_sha256", "raw"),
            ("transport_patch_sha256", "transport"),
            ("canonical_patch_sha256", "transport_fallback"),
            ("evaluated_patch_sha256", "transport_fallback"),
            ("cand_tree_sha256", "post_tree"),
            ("post_apply_tree_sha256", "post_tree_fallback"),
            ("eval_tree_sha256", "eval_tree"),
            ("report_sha256", "report_sha"),
            ("legacy_rstrip_patch_sha256", "legacy_rstrip"),
        ):
            val = wobj.get(field_name)
            if isinstance(val, str) and HEX64_RE.match(val.strip().lower()):
                hval = val.strip().lower()
                if target == "base_tree":
                    witness_base_tree = hval
                elif target == "raw":
                    witness_raw = hval
                elif target == "transport":
                    witness_transport = hval
                elif target == "transport_fallback" and witness_transport is None:
                    witness_transport = hval
                elif target == "post_tree":
                    witness_post_tree = hval
                elif target == "post_tree_fallback" and witness_post_tree is None:
                    witness_post_tree = hval
                elif target == "eval_tree":
                    witness_eval_tree = hval
                elif target == "report_sha":
                    witness_report_sha = hval
                elif target == "legacy_rstrip":
                    witness_legacy_rstrip = hval
        if any(x is not None for x in (witness_raw, witness_transport, witness_post_tree, witness_eval_tree, witness_joint_sha)):
            witness_source = witness_file.relative_to(bundle).as_posix()

    if witness_transport is None and witness_raw is None and isinstance(report, dict):
        val = report.get("transport_patch_sha256") or report.get("canonical_patch_sha256") or report.get("evaluated_patch_sha256")
        if isinstance(val, str) and HEX64_RE.match(val.strip().lower()):
            witness_transport = val.strip().lower()
            witness_source = "evaluation_report_field"

    def _result(
        verdict3: str,
        reason: str | None,
        status: str,
        tier: str,
        *,
        audit_note: str | None = None,
        w_sha: str | None = None,
    ) -> dict[str, Any]:
        return {
            "verdict3": verdict3,
            "reason": reason,
            "witness_status": status,
            "witness_tier": tier,
            "audit_note": audit_note,
            "test_overlay_intersection": witness_test_overlay_intersection,
            "candidate_canonical_sha256": cand_transport,
            "candidate_raw_sha256": cand_raw,
            "candidate_post_apply_tree_sha256": cand_post_tree,
            "candidate_eval_tree_sha256": cand_eval_tree,
            "witness_sha256": w_sha if w_sha is not None else (witness_transport or witness_raw),
            "witness_joint_sha256": witness_joint_sha,
        }

    # Verify joint report binding whenever both witness and observed report hashes exist.
    if witness_report_sha is not None and report_sha256 is not None and witness_report_sha != report_sha256.lower():
        return _result("REJECT", "witness_report_sha256_mismatch", f"REPORT_HASH_MISMATCH({witness_source})", WITNESS_TIER_W2)

    # Verify base_tree and apply_method bindings whenever both sides supply them.
    if witness_base_tree is not None and cand_base_tree is not None and witness_base_tree != cand_base_tree:
        return _result("REJECT", "witness_base_tree_mismatch", f"BASE_TREE_MISMATCH({witness_source})", WITNESS_TIER_W2)

    if witness_apply_method is not None and cand_apply_method is not None and witness_apply_method != cand_apply_method:
        return _result("REJECT", "witness_apply_method_mismatch", f"APPLY_METHOD_MISMATCH({witness_source})", WITNESS_TIER_W2)

    # Verify external trust anchor when supplied outside the bundle.
    if ext_anchor is not None:
        if witness_source is not None:
            valid_anchors = {x for x in (witness_joint_sha, witness_transport, witness_raw, witness_post_tree, witness_eval_tree) if x}
            if ext_anchor not in valid_anchors:
                return _result("REJECT", "witness_anchor_mismatch", f"EXTERNAL_ANCHOR_CONFLICT({witness_source})", WITNESS_TIER_W0, w_sha=ext_anchor)
        else:
            if ext_anchor in {x for x in (cand_transport, cand_raw, cand_post_tree, cand_eval_tree) if x}:
                tier = WITNESS_TIER_W3 if ext_anchor in {cand_post_tree, cand_eval_tree} else WITNESS_TIER_W1
                if require_tree_witness and tier == WITNESS_TIER_W1:
                    return _result("UNKNOWN", "patch_only_witness_leaves_tree_open", "PATCH_ONLY_EXTERNAL_ANCHOR_NO_TREE", WITNESS_TIER_W1, w_sha=ext_anchor)
                note = "PATCH_IDENTITY_ONLY_NO_TREE_LINK" if tier == WITNESS_TIER_W1 else None
                return _result("ADMIT", None, "VERIFIED_EXTERNAL_WITNESS_ANCHOR", tier, audit_note=note, w_sha=ext_anchor)
            return _result("REJECT", "patch_evaluation_witness_mismatch", "MISMATCH(external_witness_anchor)", WITNESS_TIER_W0, w_sha=ext_anchor)

    if witness_source is None:
        return _result(
            "UNKNOWN" if strict_witness else "ADMIT",
            "insufficient_patch_witness" if strict_witness else None,
            "UNWITNESSED_PATCH_BINDING",
            WITNESS_TIER_W0,
            w_sha=None,
        )

    # 1. Highest authority: post-apply tree SHA-256 (and stage-2 eval_tree_sha256 when present).
    if cand_post_tree is not None and witness_post_tree is not None:
        if cand_post_tree != witness_post_tree:
            return _result("REJECT", "patch_post_apply_tree_mismatch", f"POST_APPLY_TREE_MISMATCH({witness_source})", WITNESS_TIER_W2)
        if cand_eval_tree is not None and witness_eval_tree is not None and cand_eval_tree != witness_eval_tree:
            return _result("REJECT", "witness_eval_tree_mismatch", f"EVAL_TREE_MISMATCH({witness_source})", WITNESS_TIER_W2)
        if require_tree_witness and report_sha256 is not None and witness_report_sha is None:
            return _result("UNKNOWN", "witness_missing_report_binding", f"MISSING_REPORT_BINDING({witness_source})", WITNESS_TIER_W2)
        tier = WITNESS_TIER_W3 if ext_anchor is not None else WITNESS_TIER_W2
        status = (
            f"VERIFIED_EXTERNAL_JOINT_POST_APPLY_TREE({witness_source})"
            if ext_anchor is not None
            else f"VERIFIED_POST_APPLY_TREE({witness_source})"
        )
        note = (
            f"test_overlay_overwrote_candidate_paths({','.join(witness_test_overlay_intersection)})"
            if witness_test_overlay_intersection
            else None
        )
        return _result("ADMIT", None, status, tier, audit_note=note)

    # 2. Byte-preserving transport match (W1 patch digest only — no verified post-apply tree).
    if (witness_raw is not None and cand_raw == witness_raw) or (
        witness_transport is not None and cand_transport == witness_transport
    ):
        if require_tree_witness:
            return _result(
                "UNKNOWN",
                "patch_only_witness_leaves_tree_open",
                f"PATCH_ONLY_WITNESS_LEAVES_TREE_OPEN({witness_source})",
                WITNESS_TIER_W1,
            )
        status = (
            f"VERIFIED_EXTERNAL_WITNESS_ANCHOR({witness_source})"
            if ext_anchor is not None
            else f"VERIFIED_PATCH_TRANSPORT({witness_source})"
        )
        return _result("ADMIT", None, status, WITNESS_TIER_W1, audit_note="PATCH_IDENTITY_ONLY_NO_TREE_LINK")

    # 3. Hunk-line whitespace/CRLF divergence without frozen base-tree adjudication -> UNKNOWN.
    if witness_legacy_rstrip is not None and cand_legacy_rstrip == witness_legacy_rstrip:
        return _result(
            "UNKNOWN",
            "ambiguous_patch_whitespace_without_base_tree",
            f"UNDECIDABLE_WHITESPACE_WITHOUT_BASE_TREE({witness_source})",
            WITNESS_TIER_W1,
        )

    return _result("REJECT", "patch_evaluation_witness_mismatch", f"MISMATCH({witness_source})", WITNESS_TIER_W1)


def evaluate_admission_v2(
    root: Path,
    bundle: Path,
    contract: dict[str, Any],
    *,
    authorization: dict[str, Any],
    source_lookup: Callable[[Path, str, str], str] = source_hash,
    strict_witness: bool = True,
    require_tree_witness: bool = False,
    external_witness_sha256: str | None = None,
    candidate_post_apply_tree_sha256: str | None = None,
    candidate_base_tree_sha256: str | None = None,
    candidate_apply_method: str | None = None,
    candidate_eval_tree_sha256: str | None = None,
    base_tree: dict[str, Any] | None = None,
    apply_config: tuple[str, ...] = ("--whitespace=nowarn",),
    apply_method: str | None = None,
    test_patch: str | None = None,
    test_overlay_paths: list[str] | tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Three-valued CACTUS v2/v3 admission evaluator (Kleene V3 + entity-set image + three-stage witness)."""
    started = time.perf_counter()
    integrity_errors = validate_bundle(bundle)
    if integrity_errors:
        return {
            "policy_version": "cactus_v2",
            "verdict3": "REJECT",
            "admitted": False,
            "integrity_passed": False,
            "stage": "integrity",
            "reasons": integrity_errors,
            "unknown_reasons": [],
            "audit_notes": [],
            "evaluator_valid": False,
            "resolved": False,
            "witness_status": "NOT_REACHED",
            "witness_tier": WITNESS_TIER_W0,
            "elapsed_sec": time.perf_counter() - started,
        }

    reject_reasons: list[str] = []
    unknown_reasons: list[str] = []
    audit_notes: list[str] = []
    predicate_verdicts: list[str] = ["ADMIT"]
    evaluator_valid = False
    resolved = False
    witness_status = "NOT_EVALUATED"
    witness_tier = WITNESS_TIER_W0

    try:
        manifest = read_json(bundle / "run_manifest.json")
        raw = read_json(bundle / "raw/result.json")
        config = read_json(bundle / "resolved_config.json")
        frozen = read_json(bundle / "contract.json")
        data, evidence = raw["data"], raw["evidence"]

        if canonical_json(frozen) != canonical_json(contract):
            reject_reasons.append("contract_frozen_mismatch")
        contract_digest = hashlib.sha256(canonical_json(contract).encode()).hexdigest()
        if (
            validate_session_authorization(authorization)
            or authorization.get("status") != "approved"
            or authorization.get("experiment_id") != contract.get("experiment_id")
            or authorization.get("contract_sha256") != contract_digest
        ):
            reject_reasons.append("authorization_contract_mismatch")
        if manifest.get("experiment_id") != contract.get("experiment_id"):
            reject_reasons.append("experiment_contract_mismatch")
        if manifest.get("code", {}).get("commit") != contract.get("source", {}).get("git_commit"):
            reject_reasons.append("source_commit_mismatch")
        if manifest.get("code", {}).get("dirty"):
            reject_reasons.append("dirty_tree_execution")

        for part, path_key, reason in [
            ("workload", "driver", "contract_driver_source_hash_mismatch"),
            ("derivation", "script", "contract_derivation_source_hash_mismatch"),
        ]:
            actual = source_lookup(root, manifest["code"]["commit"], contract[part][path_key])
            if actual != contract[part]["sha256"]:
                reject_reasons.append(reason)

        task_id = data.get("task_id")
        if not isinstance(task_id, str) or not task_id:
            reject_reasons.append("task_identity_mismatch")
        elif manifest.get("task_id") != task_id or config.get("task", {}).get("task_id") != task_id:
            reject_reasons.append("task_identity_mismatch")

        reports = [p for p in sorted((bundle / "evaluation").glob("*.json")) if p.name != "patch_witness.json"]
        report = read_json(reports[0]) if len(reports) == 1 else {}
        report_sha256 = hashlib.sha256(reports[0].read_bytes()).hexdigest() if len(reports) == 1 else None
        evaluator_valid = valid_evaluator(report, task_id)
        resolved = evaluator_valid and report["resolved_instances"] == 1
        if not evaluator_valid:
            reject_reasons.append("no_valid_official_evaluator")
        if bool(data.get("evaluator_valid")) != evaluator_valid or bool(data.get("resolved")) != resolved:
            reject_reasons.append("raw_evaluator_result_mismatch")

        # Patch format check (accepts transport-normalized benign comments/blank lines before diff --git)
        patch_text = extract_task_patch(bundle, task_id) if isinstance(task_id, str) else None
        patch_ok = False
        if patch_text is not None:
            canon = canonicalize_patch(patch_text)
            patch_ok = canon.startswith("diff --git ") and "\n--- " in canon and "\n+++ " in canon and "\n@@" in canon
        if not patch_ok and not valid_patch(bundle, task_id or ""):
            reject_reasons.append("no_valid_prediction_patch")
        elif isinstance(task_id, str):
            wres = evaluate_patch_witness_v2(
                bundle,
                task_id,
                report,
                strict_witness=strict_witness,
                require_tree_witness=require_tree_witness,
                external_witness_sha256=external_witness_sha256,
                candidate_post_apply_tree_sha256=candidate_post_apply_tree_sha256,
                candidate_base_tree_sha256=candidate_base_tree_sha256,
                candidate_apply_method=candidate_apply_method,
                candidate_eval_tree_sha256=candidate_eval_tree_sha256,
                base_tree=base_tree,
                apply_config=apply_config,
                apply_method=apply_method,
                test_patch=test_patch,
                test_overlay_paths=test_overlay_paths,
                report_sha256=report_sha256,
            )
            witness_status = wres["witness_status"]
            witness_tier = wres.get("witness_tier", WITNESS_TIER_W0)
            predicate_verdicts.append(wres["verdict3"])
            if wres["verdict3"] == "REJECT" and wres["reason"]:
                reject_reasons.append(wres["reason"])
            elif wres["verdict3"] == "UNKNOWN" and wres["reason"]:
                unknown_reasons.append(wres["reason"])
            elif witness_status == "UNWITNESSED_PATCH_BINDING":
                audit_notes.append("UNWITNESSED_PATCH_BINDING")
            if wres.get("audit_note"):
                audit_notes.append(str(wres["audit_note"]))

        billing = read_json(bundle / "billing/litellm_spend.json")
        reject_reasons.extend(
            _billing_admission_errors(
                contract=contract,
                billing=billing,
                data=data,
                root=root,
                commit=str(manifest["code"]["commit"]),
                source_lookup=source_lookup,
            )
        )
        if evidence.get("origin_type") != "measured" or evidence.get("integrity_status") != "verified":
            reject_reasons.append("raw_evidence_not_verified_measured")
        if manifest.get("environment", {}).get("capture_mode") != "observed":
            reject_reasons.append("environment_not_observed")

        model = config.get("model", {})
        expected_model = contract.get("model", {})
        if expected_model.get("model_version") and model.get("model_version") != expected_model["model_version"]:
            reject_reasons.append("model_version_contract_mismatch")

        if isinstance(task_id, str):
            img_res = evaluate_image_entity_v2(task_id, config.get("evaluator_image"), contract.get("images", {}))
            predicate_verdicts.append(img_res["verdict3"])
            if img_res["verdict3"] == "REJECT" and img_res["reason"]:
                reject_reasons.append(img_res["reason"])
            elif img_res["verdict3"] == "UNKNOWN" and img_res["reason"]:
                unknown_reasons.append(img_res["reason"])
            elif img_res.get("audit_note") and "duplicate" in img_res["audit_note"]:
                audit_notes.append(img_res["audit_note"])
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError):
        reject_reasons.append("admission_evidence_unreadable")

    if reject_reasons:
        predicate_verdicts.append("REJECT")
    if unknown_reasons:
        predicate_verdicts.append("UNKNOWN")
    verdict3 = kleene_and(predicate_verdicts)

    return {
        "policy_version": "cactus_v2",
        "verdict3": verdict3,
        "admitted": verdict3 == "ADMIT",
        "integrity_passed": True,
        "stage": "none" if verdict3 == "ADMIT" else ("unknown" if verdict3 == "UNKNOWN" else "semantic"),
        "reasons": sorted(set(reject_reasons)),
        "unknown_reasons": sorted(set(unknown_reasons)),
        "audit_notes": sorted(set(audit_notes)),
        "evaluator_valid": evaluator_valid,
        "resolved": resolved,
        "witness_status": witness_status,
        "witness_tier": witness_tier,
        "elapsed_sec": time.perf_counter() - started,
    }


def extract_objective_bundle_primitives(
    root: Path,
    bundle: Path,
    contract: dict[str, Any],
    *,
    authorization: dict[str, Any],
    source_lookup: Callable[[Path, str, str], str] = source_hash,
    fallback_witness_raw_sha256: str | None = None,
    fallback_witness_canon_sha256: str | None = None,
    candidate_post_apply_tree_sha256: str | None = None,
    base_tree: dict[str, bytes] | None = None,
    apply_config: tuple[str, ...] = ("--whitespace=nowarn",),
) -> dict[str, Any]:
    """Extract purely objective file/hash/JSON primitives from an on-disk bundle.

    Contains ZERO mutation labels, ZERO precomputed admission reasons, and ZERO
    workstation paths so downstream baselines run strictly blind over raw evidence.
    """
    integrity_passed = len(validate_bundle(bundle)) == 0
    manifest = read_json(bundle / "run_manifest.json")
    raw = read_json(bundle / "raw/result.json")
    config = read_json(bundle / "resolved_config.json")
    frozen = read_json(bundle / "contract.json")
    billing = read_json(bundle / "billing/litellm_spend.json")
    data, evidence = raw["data"], raw["evidence"]

    raw_task_id = str(data.get("task_id") or "")
    manifest_task_id = str(manifest.get("task_id") or "")
    config_task_id = str(config.get("task", {}).get("task_id") or "")

    reports = [p for p in sorted((bundle / "evaluation").glob("*.json")) if p.name != "patch_witness.json"]
    report = read_json(reports[0]) if len(reports) == 1 else {}
    report_sha256 = hashlib.sha256(reports[0].read_bytes()).hexdigest() if len(reports) == 1 else None
    evaluator_valid = bool(valid_evaluator(report, raw_task_id))
    official_resolved = bool(evaluator_valid and report.get("resolved_instances") == 1)

    bundle_contract_sha = hashlib.sha256(canonical_json(frozen).encode("utf-8")).hexdigest()
    ext_contract_sha = hashlib.sha256(canonical_json(contract).encode("utf-8")).hexdigest()

    commit = str(manifest.get("code", {}).get("commit") or "")
    try:
        actual_driver_sha: str | None = source_lookup(root, commit, contract["workload"]["driver"])
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError):
        actual_driver_sha = None
    try:
        actual_derivation_sha: str | None = source_lookup(root, commit, contract["derivation"]["script"])
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError):
        actual_derivation_sha = None

    patch_text = extract_task_patch(bundle, raw_task_id) if raw_task_id else None
    patch_syntax_valid = False
    cand_raw_sha: str | None = None
    cand_transport_sha: str | None = None
    cand_legacy_rstrip_sha: str | None = None
    cand_apply_ok: bool | None = None
    if patch_text is not None:
        cand_raw_sha = hashlib.sha256(patch_text.encode("utf-8")).hexdigest()
        cand_transport_sha = canonical_patch_sha256(patch_text)
        cand_legacy_rstrip_sha = legacy_rstrip_patch_sha256(patch_text)
        canon = canonicalize_patch(patch_text)
        patch_syntax_valid = (
            canon.startswith("diff --git ")
            and "\n--- " in canon
            and "\n+++ " in canon
            and "\n@@" in canon
        ) or bool(valid_patch(bundle, raw_task_id))
        if candidate_post_apply_tree_sha256 is None and base_tree is not None:
            ares = apply_patch_to_base_tree(base_tree, patch_text, apply_config=apply_config)
            cand_apply_ok = bool(ares["applied"])
            if cand_apply_ok:
                candidate_post_apply_tree_sha256 = ares["post_apply_tree_sha256"]
        elif candidate_post_apply_tree_sha256 is not None:
            cand_apply_ok = True

    witness_raw_sha: str | None = fallback_witness_raw_sha256
    witness_transport_sha: str | None = fallback_witness_canon_sha256
    witness_post_tree_sha: str | None = None
    witness_legacy_rstrip_sha: str | None = None
    witness_report_sha: str | None = None
    witness_joint_sha: str | None = None
    witness_joint_valid: bool | None = None
    witness_file = bundle / "witness/patch_witness.json"
    if not witness_file.is_file():
        witness_file = bundle / "evaluation/patch_witness.json"
    if witness_file.is_file():
        wobj = read_json(witness_file)
        if wobj.get("task_id") in (None, raw_task_id):
            if isinstance(wobj.get("raw_patch_sha256"), str):
                witness_raw_sha = wobj["raw_patch_sha256"].lower()
            if isinstance(wobj.get("transport_patch_sha256"), str):
                witness_transport_sha = wobj["transport_patch_sha256"].lower()
            elif isinstance(wobj.get("canonical_patch_sha256"), str):
                witness_transport_sha = wobj["canonical_patch_sha256"].lower()
            if isinstance(wobj.get("post_apply_tree_sha256"), str):
                witness_post_tree_sha = wobj["post_apply_tree_sha256"].lower()
            if isinstance(wobj.get("legacy_rstrip_patch_sha256"), str):
                witness_legacy_rstrip_sha = wobj["legacy_rstrip_patch_sha256"].lower()
            if isinstance(wobj.get("report_sha256"), str):
                witness_report_sha = wobj["report_sha256"].lower()
            if isinstance(wobj.get("joint_witness_sha256"), str):
                witness_joint_sha = wobj["joint_witness_sha256"].lower()
                core_obj = {k: v for k, v in wobj.items() if k != "joint_witness_sha256"}
                recomputed = hashlib.sha256(canonical_json(core_obj).encode("utf-8")).hexdigest()
                witness_joint_valid = witness_joint_sha == recomputed

    try:
        billing_errs = _billing_admission_errors(
            contract=contract,
            billing=billing,
            data=data,
            root=root,
            commit=commit,
            source_lookup=source_lookup,
        )
        billing_reconciled = len(billing_errs) == 0
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError):
        billing_reconciled = False

    observed_img = config.get("evaluator_image")
    observed_img_norm = observed_img.strip().lower() if isinstance(observed_img, str) and observed_img.strip() else None
    contract_images = contract.get("images", {})
    img_entries = list(contract_images.values()) if isinstance(contract_images, dict) else list(contract_images)
    suffix = "." + raw_task_id.replace("__", "_1776_").lower() if raw_task_id else ""
    matched_imgs = [
        img for img in img_entries
        if isinstance(img, dict) and suffix and str(img.get("repository", "")).lower().endswith(suffix)
    ]
    unique_entities: set[str] = set()
    all_valid_digest = bool(matched_imgs)
    for img in matched_imgs:
        repo = str(img.get("repository", "")).strip().lower()
        digest = str(img.get("digest", "")).strip().lower()
        if not repo or not DIGEST_RE.match(digest):
            all_valid_digest = False
        else:
            unique_entities.add(f"{repo}@{digest}")

    return {
        "bundle_available": True,
        "integrity_passed": integrity_passed,
        "evaluator_valid": evaluator_valid,
        "official_resolved": official_resolved,
        "raw_evaluator_valid": bool(data.get("evaluator_valid")),
        "raw_resolved": bool(data.get("resolved")),
        "report_sha256": report_sha256,
        "manifest_task_id": manifest_task_id,
        "config_task_id": config_task_id,
        "raw_task_id": raw_task_id,
        "bundle_contract_canonical_sha256": bundle_contract_sha,
        "external_contract_canonical_sha256": ext_contract_sha,
        "auth_schema_valid": len(validate_session_authorization(authorization)) == 0,
        "auth_status": str(authorization.get("status") or ""),
        "auth_experiment_id": str(authorization.get("experiment_id") or ""),
        "auth_contract_sha256": str(authorization.get("contract_sha256") or ""),
        "contract_experiment_id": str(contract.get("experiment_id") or ""),
        "manifest_experiment_id": str(manifest.get("experiment_id") or ""),
        "manifest_git_commit": commit,
        "contract_source_commit": str(contract.get("source", {}).get("git_commit") or ""),
        "manifest_dirty": bool(manifest.get("code", {}).get("dirty")),
        "declared_driver_sha256": str(contract.get("workload", {}).get("sha256") or ""),
        "actual_driver_sha256": actual_driver_sha,
        "declared_derivation_sha256": str(contract.get("derivation", {}).get("sha256") or ""),
        "actual_derivation_sha256": actual_derivation_sha,
        "patch_syntax_valid": patch_syntax_valid,
        "cand_raw_patch_sha256": cand_raw_sha,
        "cand_canon_patch_sha256": cand_transport_sha,
        "cand_transport_patch_sha256": cand_transport_sha,
        "cand_legacy_rstrip_sha256": cand_legacy_rstrip_sha,
        "cand_post_apply_tree_sha256": candidate_post_apply_tree_sha256.lower() if candidate_post_apply_tree_sha256 else None,
        "cand_patch_applied": cand_apply_ok,
        "witness_raw_patch_sha256": witness_raw_sha,
        "witness_canon_patch_sha256": witness_transport_sha,
        "witness_transport_patch_sha256": witness_transport_sha,
        "witness_legacy_rstrip_sha256": witness_legacy_rstrip_sha,
        "witness_post_apply_tree_sha256": witness_post_tree_sha,
        "witness_report_sha256": witness_report_sha,
        "witness_joint_sha256": witness_joint_sha,
        "witness_joint_valid": witness_joint_valid,
        "billing_reconciled": billing_reconciled,
        "raw_origin_type": str(evidence.get("origin_type") or ""),
        "raw_integrity_status": str(evidence.get("integrity_status") or ""),
        "env_capture_mode": str(manifest.get("environment", {}).get("capture_mode") or ""),
        "expected_model_version": contract.get("model", {}).get("model_version"),
        "observed_model_version": config.get("model", {}).get("model_version"),
        "observed_evaluator_image": observed_img_norm,
        "contract_task_image_raw_count": len(matched_imgs),
        "contract_task_image_entities": sorted(unique_entities),
        "contract_task_image_all_valid_digest": all_valid_digest,
    }
