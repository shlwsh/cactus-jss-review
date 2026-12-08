"""Check staged or committed evidence using Git objects, including ignored files."""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import re
import subprocess

from cactus.governance.evidence_locations import relative_path


def git(repo: Path, *args: str) -> bytes:
    return subprocess.check_output(["git", "-C", str(repo), *args])


def protected(path: str) -> bool:
    parts = path.split("/")
    if parts[0] not in {"ist", "jss", "acm"}:
        return False
    if path.endswith("/predict.log") and "RUN-" in path:
        return True
    if len(parts) >= 4 and parts[1:3] == ["experiments", "quarantine"]:
        return parts[3] != "catalog.json" and path != f"{parts[0]}/experiments/quarantine/generator_sources/index.json"
    return len(parts) >= 4 and parts[1:3] in (["experiments", "runs"], ["experiments", "validation"])


def scoped_run(path: str) -> str | None:
    parts = path.split("/")
    if parts[1:3] not in (["experiments", "runs"], ["experiments", "validation"]):
        return None
    for index, part in enumerate(parts[3:-1], 3):
        if part.startswith("RUN-"):
            return "/".join(parts[:index + 1])
    return None


def verify_git_run(repo: Path, root: str, head: str | None) -> None:
    if head is None:
        listing = git(repo, "ls-files", "--stage", "-z", "--", root + "/")
    else:
        listing = git(repo, "ls-tree", "-r", "-z", head, "--", root + "/")
    members = {}
    for entry in listing.rstrip(b"\0").split(b"\0"):
        if not entry:
            continue
        metadata, path = entry.split(b"\t", 1)
        mode, left, right = metadata.decode("ascii").split()
        if mode not in {"100644", "100755"} or (head is None and right != "0"):
            raise ValueError(f"{root} contains a linked, special or unmerged Git entry")
        members[path.decode(errors="surrogateescape").removeprefix(root + "/")] = left if head is None else right
    required = {"checksums.sha256", "run_manifest.json", "resolved_config.json"}
    if not required <= members.keys():
        raise ValueError(f"{root} lacks required sealed RUN files in Git")
    checksums = git(repo, "cat-file", "blob", members.pop("checksums.sha256")).decode("utf-8")
    expected = {}
    for line in checksums.splitlines():
        digest, separator, name = line.partition("  ")
        if not separator or not re.fullmatch(r"[0-9a-f]{64}", digest) or relative_path(name) != name or name in expected:
            raise ValueError(f"{root} has an invalid or duplicate sealed checksum")
        expected[name] = digest
    if expected.keys() != members.keys():
        missing = sorted(expected.keys() - members.keys())
        extra = sorted(members.keys() - expected.keys())
        raise ValueError(f"{root} Git content differs from its seal. Missing {missing[:8]}. Unsealed {extra[:8]}.")
    for name, digest in expected.items():
        if hashlib.sha256(git(repo, "cat-file", "blob", members[name])).hexdigest() != digest:
            raise ValueError(f"{root}/{name} does not match sealed SHA-256 in Git")


def check(repo: Path, base: str | None = None, head: str | None = None) -> None:
    if (base is None) != (head is None):
        raise ValueError("pass both --base and --head, or check the staged index")
    if base is None:
        revision = ("--cached",)
    else:
        base = git(repo, "rev-parse", "--verify", "--end-of-options", base + "^{commit}").decode().strip()
        head = git(repo, "rev-parse", "--verify", "--end-of-options", head + "^{commit}").decode().strip()
        revision = (base, head)
    records = git(repo, "diff", "--name-status", "--no-renames", "--diff-filter=ADMT", "-z", *revision, "--")
    fields = records.decode(errors="surrogateescape").split("\0")[:-1]
    violations = []
    run_roots = set()
    for status, path in zip(fields[::2], fields[1::2]):
        if protected(path):
            if status != "A":
                violations.append(f"{status} {path}")
            elif (root := scoped_run(path)) is not None:
                run_roots.add(root)
    if violations:
        raise ValueError("Git changes would rewrite or remove preserved evidence.\n" + "\n".join(violations[:20]))
    for root in sorted(run_roots):
        verify_git_run(repo, root, head)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[4])
    parser.add_argument("--base")
    parser.add_argument("--head")
    args = parser.parse_args()
    try:
        check(args.repo, args.base, args.head)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"EVIDENCE RETENTION FAIL: {exc}")
        return 2
    print("EVIDENCE RETENTION PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
