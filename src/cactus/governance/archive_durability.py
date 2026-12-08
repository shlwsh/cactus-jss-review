"""Preserve sealed evidence on two stores and verify restoration from the backup."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from tempfile import TemporaryDirectory

from cactus.governance.canonical import canonical_json, utc_now
from cactus.governance.evidence_locations import confined, fingerprint, no_links, sha256
from cactus.governance.schema import validate_approval_marker, validate_session_authorization
from cactus.runner.bundle_validator import validate_bundle

KINDS = ("run", "validation", "source", "quarantine")
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,179}")
SHA256 = re.compile(r"[0-9a-f]{64}")


def identity(value: str) -> str:
    if not ID.fullmatch(value):
        raise ValueError("invalid evidence or storage identity")
    return value


def validate_tree(source: Path, kind: str, expected: str | None) -> dict:
    if any(not (path.is_dir() or path.is_file()) for path in source.rglob("*")):
        raise ValueError("evidence contains an unsupported filesystem entry")
    tree = fingerprint(source)
    if not tree["file_count"]:
        raise ValueError("evidence tree is empty")
    if expected is not None and (not SHA256.fullmatch(expected) or tree["content_sha256"] != expected):
        raise ValueError("evidence tree differs from its frozen SHA-256")
    if kind == "run" and (not source.name.startswith("RUN-") or validate_bundle(source)):
        raise ValueError("formal evidence requires a valid sealed RUN bundle")
    return tree


def validate_run_references(source: Path, references: dict[str, Path]):
    if set(references) != {"contract.json", "authorization.json"}:
        raise ValueError("formal RUN archival requires the independent contract and authorization")
    contract = json.loads(references["contract.json"].read_bytes())
    authorization = json.loads(references["authorization.json"].read_bytes())
    if not isinstance(contract, dict) or contract != json.loads((source / "contract.json").read_bytes()):
        raise ValueError("RUN and independent archived contract differ")
    if not isinstance(authorization, dict) or authorization.get("experiment_id") != contract.get("experiment_id"):
        raise ValueError("archived authorization does not bind the RUN experiment")
    if authorization.get("authorization_type") == "session_confirmation":
        digest = hashlib.sha256(canonical_json(contract).encode("utf-8")).hexdigest()
        if validate_session_authorization(authorization) or authorization.get("contract_sha256") != digest:
            raise ValueError("archived session authorization does not bind the frozen contract")
    elif validate_approval_marker(authorization):
        raise ValueError("archived approval marker is invalid")


def durable_copy(source, destination):
    no_links(Path(source))
    with open(source, "rb") as reader, open(destination, "xb") as writer:
        shutil.copyfileobj(reader, writer, 1024 * 1024)
        writer.flush()
        os.fsync(writer.fileno())
    shutil.copystat(source, destination, follow_symlinks=False)
    return destination


def sync_directory(path: Path):
    if hasattr(os, "O_DIRECTORY"):
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


class ArchiveStores:
    """Paths are local configuration, while receipts record only portable identities."""

    def __init__(self, project_root: Path, config: dict):
        project = project_root.resolve()
        project = next((path for path in (project, *project.parents) if (path / ".git").exists()), project)
        if config.get("schema_version") != "1.0":
            raise ValueError("archive configuration requires schema_version 1.0")
        stores = []
        for role in ("primary", "backup"):
            entry = config[role]
            root = Path(entry["root"])
            if not root.is_absolute() or not root.is_dir():
                raise ValueError(f"{role} archive root must be an existing absolute directory")
            for part in (*reversed(root.parents), root):
                no_links(part)
            root = root.resolve()
            if root == Path(root.anchor) or root.is_relative_to(project) or project.is_relative_to(root):
                raise ValueError(f"{role} must be a dedicated directory outside the project")
            stores.append((identity(entry["id"]), root))
        (self.primary_id, self.primary), (self.backup_id, self.backup) = stores
        if self.primary_id == self.backup_id or self.primary.stat().st_dev == self.backup.stat().st_dev:
            raise ValueError("primary and backup require distinct storage IDs and mounted devices")
        if self.backup.is_relative_to(self.primary) or self.primary.is_relative_to(self.backup):
            raise ValueError("archive roots must be independent directories")
        self.devices = tuple(root.stat().st_dev for _, root in stores)
        self.source_snapshots = config.get("source_snapshots", {})
        self._check_mounts()

    def _check_mounts(self):
        for index, (store_id, root) in enumerate(((self.primary_id, self.primary), (self.backup_id, self.backup))):
            marker = confined(root, ".cactus-archive-store.json")
            if root.stat().st_dev != self.devices[index] or not marker.is_file():
                raise ValueError(f"registered archive mount unavailable for {store_id}")
            if json.loads(marker.read_bytes()) != {"schema_version": "1.0", "storage_id": store_id}:
                raise ValueError(f"archive mount identity mismatch for {store_id}")

    @classmethod
    def configured(cls, project_root: Path) -> ArchiveStores:
        config_path = os.environ.get("CACTUS_ARCHIVE_CONFIG")
        if not config_path or not Path(config_path).is_absolute():
            raise ValueError("set CACTUS_ARCHIVE_CONFIG to an absolute archive configuration path")
        try:
            return cls(project_root, json.loads(Path(config_path).read_text(encoding="utf-8")))
        except (KeyError, TypeError, AttributeError) as exc:
            raise ValueError("invalid primary/backup archive configuration") from exc

    def preflight(self):
        self._check_mounts()
        for root in (self.primary, self.backup):
            with TemporaryDirectory(prefix=".archive-probe-", dir=root) as tmp:
                probe = Path(tmp) / "probe"
                probe.write_bytes(b"archive preflight\n")
                if probe.read_bytes() != b"archive preflight\n":
                    raise ValueError("archive storage failed the read/write probe")

    def verify_source_commit(self, commit: str):
        """Require a self-contained historical Git bundle on the protected stores."""
        if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", commit):
            raise ValueError("provide the full frozen Git object ID")
        try:
            snapshot = self.source_snapshots[commit]
            name, expected = snapshot["id"], snapshot["tree_sha256"]
        except (KeyError, TypeError) as exc:
            raise ValueError("no frozen source archive for the contract Git commit") from exc
        self.verify("source", name, expected, git_commit=commit)

    @staticmethod
    def _verify_git_objects(bundle: Path, repository: Path, commit: str):
        environment = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
        environment.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        format_name = "sha1" if len(commit) == 40 else "sha256"
        commands = (
            ("init", ["init", "--bare", "--quiet", f"--object-format={format_name}", str(repository)]),
            ("bundle verify", ["-C", str(repository), "bundle", "verify", str(bundle)]),
            ("bundle unbundle", ["-C", str(repository), "bundle", "unbundle", str(bundle)]),
            ("fsck", ["-C", str(repository), "fsck", "--full", "--no-reflogs", commit]),
            ("cat-file", ["-C", str(repository), "cat-file", "-e", commit + "^{commit}"]),
        )
        for step, command in commands:
            result = subprocess.run(["git", *command], capture_output=True, env=environment)
            if result.returncode:
                raise ValueError(f"restored source Git object verification failed at {step}")

    def _locations(self, kind: str, name: str):
        self._check_mounts()
        if kind not in KINDS:
            raise ValueError("unknown archive kind")
        identity(name)
        return [confined(root, f"{kind}/{name}") for root in (self.primary, self.backup)]

    @contextmanager
    def _locked(self, kind: str, name: str):
        lock = confined(self.primary, f".locks/{kind}-{name}")
        lock.parent.mkdir(exist_ok=True)
        lock.mkdir()
        try:
            yield
        finally:
            lock.rmdir()

    @staticmethod
    def _receipt(path: Path) -> Path:
        return path.with_name(path.name + ".receipt.json")

    @staticmethod
    def _stage(entry, source, references, tree, reference_hashes):
        if not entry.exists():
            entry.parent.mkdir(exist_ok=True)
            with TemporaryDirectory(prefix=".archive-", dir=entry.parent) as stage:
                copy = Path(stage) / "entry"
                shutil.copytree(source, copy / "tree" / source.name, symlinks=True, copy_function=durable_copy)
                frozen = copy / "frozen"
                frozen.mkdir()
                for name, path in references.items():
                    durable_copy(path, frozen / name)
                ArchiveStores._verify_copy(copy, source.name, tree, reference_hashes)
                for directory in sorted((p for p in copy.rglob("*") if p.is_dir()), key=lambda p: len(p.parts), reverse=True):
                    sync_directory(directory)
                sync_directory(copy)
                copy.rename(entry)
                sync_directory(entry.parent)
                sync_directory(entry.parent.parent)
        ArchiveStores._verify_copy(entry, source.name, tree, reference_hashes)

    @staticmethod
    def _verify_copy(entry, name, tree, reference_hashes):
        actual = fingerprint(confined(entry, f"tree/{name}"))
        frozen = fingerprint(confined(entry, "frozen"))
        if actual != tree or frozen["file_hashes_relative_to_directory"] != reference_hashes:
            raise ValueError("archive copy differs from the frozen evidence or control files")

    @staticmethod
    def _restore(backup, name, kind, tree, reference_hashes, git_commit=None):
        with TemporaryDirectory(prefix="cactus-archive-restore-") as tmp:
            restored = Path(tmp) / "entry"
            shutil.copytree(backup, restored, symlinks=True)
            ArchiveStores._verify_copy(restored, name, tree, reference_hashes)
            source = restored / "tree" / name
            validate_tree(source, kind, tree["content_sha256"])
            if git_commit is not None:
                ArchiveStores._verify_git_objects(confined(source, "source.bundle"), Path(tmp) / "git", git_commit)

    def _read_receipts(self, entries):
        records = []
        for entry in entries:
            path = self._receipt(entry)
            no_links(path)
            if path.exists():
                if not path.is_file():
                    raise ValueError("recovery receipt must be a regular file")
                record = json.loads(path.read_text(encoding="utf-8"))
                if not isinstance(record, dict):
                    raise ValueError("recovery receipt must be a JSON object")
                records.append(record)
        if len(records) == 2 and records[0] != records[1]:
            raise ValueError("primary and backup recovery receipts disagree")
        return records

    @staticmethod
    def _bind(kind, name, tree, reference_hashes, primary_id, backup_id):
        return {
            "schema_version": "1.0",
            "kind": kind,
            "evidence_id": name,
            "tree_sha256": tree["content_sha256"],
            "file_count": tree["file_count"],
            "primary_id": primary_id,
            "backup_id": backup_id,
            "frozen_sha256": reference_hashes,
        }

    def preserve(self, source: Path, kind: str, expected: str | None = None, references=None):
        source = source.absolute()
        for root in (self.primary, self.backup):
            if source.is_relative_to(root) or root.is_relative_to(source):
                raise ValueError("archive input must be separate from both archive roots")
        entries = self._locations(kind, source.name)
        for part in (*reversed(source.parents), source):
            no_links(part)
        if kind != "run" and expected is None:
            raise ValueError("provide the pre-existing frozen tree SHA-256")
        references = references or {}
        with self._locked(kind, source.name):
            tree = validate_tree(source, kind, expected)
            reference_hashes = {}
            for name, path in references.items():
                identity(name)
                path = path.absolute()
                for part in (*reversed(path.parents), path):
                    no_links(part)
                if not path.is_file():
                    raise ValueError("independent control reference must be a regular file")
                reference_hashes[name] = sha256(path)
            if kind == "run":
                validate_run_references(source, references)
            binding = self._bind(kind, source.name, tree, reference_hashes, self.primary_id, self.backup_id)
            records = self._read_receipts(entries)
            if records and any(records[0].get(key) != value for key, value in binding.items()):
                raise ValueError("existing archive receipt binds different evidence")
            for entry in entries:
                self._stage(entry, source, references, tree, reference_hashes)
            self._restore(entries[1], source.name, kind, tree, reference_hashes)
            self._check_mounts()
            if fingerprint(source) != tree:
                raise ValueError("source changed during archive verification")
            receipt = records[0] if records else {
                **binding, "restored_from": self.backup_id,
                "verified_at_utc": utc_now(),
            }
            if not self._valid_receipt(receipt, binding):
                raise ValueError("archive receipt is invalid")
            for entry in entries:
                destination = self._receipt(entry)
                if not destination.exists():
                    with TemporaryDirectory(prefix=".receipt-", dir=entry.parent) as tmp:
                        staged = Path(tmp) / "receipt.json"
                        with staged.open("w", encoding="utf-8", newline="\n") as stream:
                            json.dump(receipt, stream, sort_keys=True)
                            stream.write("\n")
                            stream.flush()
                            os.fsync(stream.fileno())
                        staged.rename(destination)
                    sync_directory(destination.parent)
            return receipt

    @staticmethod
    def _valid_receipt(receipt, binding):
        return (all(receipt.get(key) == value for key, value in binding.items())
                and receipt.get("restored_from") == binding["backup_id"]
                and re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", str(receipt.get("verified_at_utc"))) is not None)

    def verify(self, kind: str, name: str, expected: str, *, git_commit: str | None = None):
        if not isinstance(expected, str) or not SHA256.fullmatch(expected):
            raise ValueError("verify requires the expected full SHA-256")
        entries = self._locations(kind, name)
        records = self._read_receipts(entries)
        if len(records) != 2:
            raise ValueError("missing recovery receipt on primary or backup")
        tree = validate_tree(confined(entries[0], f"tree/{name}"), kind, expected)
        ref_hashes = fingerprint(confined(entries[0], "frozen"))["file_hashes_relative_to_directory"]
        if kind == "run":
            validate_run_references(entries[0] / "tree" / name, {
                name: entries[0] / "frozen" / name for name in ref_hashes
            })
        if not self._valid_receipt(records[0], self._bind(kind, name, tree, ref_hashes, self.primary_id, self.backup_id)):
            raise ValueError("recovery receipt does not bind the requested archive")
        self._verify_copy(entries[1], name, tree, ref_hashes)
        self._restore(entries[1], name, kind, tree, ref_hashes, git_commit)
        return records[0]


def recover(store: Path, kind: str, name: str, expected: str, destination: Path):
    """Recover a named archive to a new workspace when only one store survives."""
    if (not store.is_absolute() or not destination.is_absolute()
            or destination.resolve().is_relative_to(store.resolve())):
        raise ValueError("provide separate absolute paths for the surviving store and fresh workspace")
    if kind not in KINDS or not SHA256.fullmatch(expected):
        raise ValueError("recovery requires a known category and independently recorded full SHA-256")
    identity(name)
    marker = json.loads(confined(store, ".cactus-archive-store.json").read_bytes())
    store_id = identity(marker["storage_id"])
    if marker != {"schema_version": "1.0", "storage_id": store_id}:
        raise ValueError("invalid surviving store marker")
    entry = confined(store, f"{kind}/{name}")
    receipt_path = confined(store, f"{kind}/{name}.receipt.json")
    receipt = json.loads(receipt_path.read_bytes())
    source = confined(entry, f"tree/{name}")
    tree = validate_tree(source, kind, expected)
    frozen = confined(entry, "frozen")
    reference_hashes = fingerprint(frozen)["file_hashes_relative_to_directory"]
    primary, backup = receipt["primary_id"], receipt["backup_id"]
    if primary == backup or store_id not in (primary, backup):
        raise ValueError("surviving store differs from the archive receipt")
    binding = ArchiveStores._bind(kind, name, tree, reference_hashes, primary, backup)
    if not ArchiveStores._valid_receipt(receipt, binding):
        raise ValueError("surviving receipt differs from the requested evidence")
    if kind == "run":
        validate_run_references(source, {filename: frozen / filename for filename in reference_hashes})
    destination = confined(destination.parent, destination.name)
    if destination.exists():
        raise FileExistsError("recovery destination must be a new directory")
    with TemporaryDirectory(prefix=".recover-", dir=destination.parent) as tmp:
        restored = Path(tmp) / "entry"
        shutil.copytree(entry, restored, symlinks=True)
        ArchiveStores._verify_copy(restored, name, tree, reference_hashes)
        validate_tree(restored / "tree" / name, kind, expected)
        # Reserve the final path so competing attempts cannot replace it.
        destination.mkdir()
        try:
            restored.rename(destination / "restored")
        except OSError:
            destination.rmdir()
            raise
    return receipt


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("preflight", "preserve", "verify", "recover"))
    parser.add_argument("--kind", choices=KINDS)
    parser.add_argument("--project-root", type=Path, default=Path(__file__).resolve().parents[3])
    parser.add_argument("--source", type=Path)
    parser.add_argument("--id")
    parser.add_argument("--tree-sha256")
    parser.add_argument("--contract", type=Path)
    parser.add_argument("--authorization", type=Path)
    parser.add_argument("--surviving-store", type=Path)
    parser.add_argument("--destination", type=Path)
    parser.add_argument("--git-commit")
    args = parser.parse_args()
    if args.action != "preflight" and not args.kind:
        parser.error("preserve, verify and recover require --kind")
    try:
        if args.action == "recover":
            if not (args.id and args.tree_sha256 and args.surviving_store and args.destination):
                parser.error("recover requires --id, --tree-sha256, --surviving-store and --destination")
            receipt = recover(args.surviving_store, args.kind, args.id, args.tree_sha256, args.destination)
            print(json.dumps({"archive_status": "RECOVERED_FROM_SINGLE_COPY", "receipt": receipt, "checked_at_utc": utc_now()}, sort_keys=True))
            return 0
        stores = ArchiveStores.configured(args.project_root)
        if args.action == "preflight":
            if not args.git_commit:
                parser.error("preflight requires --git-commit")
            stores.preflight()
            stores.verify_source_commit(args.git_commit)
            print(json.dumps({"archive_status": "PREFLIGHT_PASS", "git_object_id": args.git_commit,
                              "checked_at_utc": utc_now()}, sort_keys=True))
            return 0
        if args.action == "preserve" and args.source:
            refs = {}
            if args.contract and args.authorization:
                refs = {"contract.json": args.contract, "authorization.json": args.authorization}
            receipt = stores.preserve(args.source, args.kind, args.tree_sha256, refs)
        elif args.action == "verify" and args.id and args.tree_sha256:
            receipt = stores.verify(args.kind, args.id, args.tree_sha256)
        else:
            parser.error("preserve requires --source; verify requires --id and --tree-sha256")
    except (OSError, ValueError, TypeError, AttributeError, KeyError) as exc:
        print(f"ARCHIVE FAIL: {exc}")
        return 2
    print(json.dumps({"archive_status": "RESTORE_VERIFIED", "receipt": receipt, "checked_at_utc": utc_now()}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
