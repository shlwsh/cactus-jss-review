"""Fail-closed structural checks for model-generated unified diffs.

The validator checks whether a diff applies to an isolated copy of its target
files and whether the resulting Python files parse. It deliberately treats
line-count and hunk-count limits as warnings: these are review signals, not
proof that a patch is incorrect.
"""
from __future__ import annotations

import ast
import re
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

__all__ = ["PatchValidator", "ValidationResult", "validate_patch"]


@dataclass
class ValidationResult:
    passed: bool
    summary: str
    syntax_errors: list[str] = field(default_factory=list)
    name_errors: list[str] = field(default_factory=list)
    type_errors: list[str] = field(default_factory=list)
    value_errors: list[str] = field(default_factory=list)
    import_errors: list[str] = field(default_factory=list)
    apply_errors: list[str] = field(default_factory=list)
    over_edit_warnings: list[str] = field(default_factory=list)
    hunk_count_warnings: list[str] = field(default_factory=list)

    @property
    def has_issues(self) -> bool:
        return any((self.syntax_errors, self.name_errors, self.type_errors,
                    self.value_errors, self.import_errors, self.apply_errors))

    @property
    def has_warnings(self) -> bool:
        return bool(self.over_edit_warnings or self.hunk_count_warnings)

    def format(self) -> str:
        labels = (
            ("SyntaxError", self.syntax_errors), ("NameError", self.name_errors),
            ("TypeError", self.type_errors), ("ValueError", self.value_errors),
            ("ImportError", self.import_errors), ("ApplyError", self.apply_errors),
            ("OverEdit", self.over_edit_warnings), ("ManyHunks", self.hunk_count_warnings),
        )
        parts = ["PASS" if self.passed else "FAIL"]
        parts.extend(f"{name}({len(items)})" for name, items in labels if items)
        return " | ".join(parts)


def _diff_files(patch: str) -> list[str]:
    """Return safe repository-relative paths named by a git unified diff."""
    paths: list[str] = []
    for line in patch.replace("\r\n", "\n").splitlines():
        if not line.startswith("diff --git "):
            continue
        match = re.match(r"^diff --git a/(.+?) b/(.+)$", line)
        if not match:
            raise ValueError("malformed diff --git header")
        old_path, new_path = match.groups()
        if old_path != new_path:
            raise ValueError("renames and copies are not supported by patch validation")
        path = PurePosixPath(new_path)
        if path.is_absolute() or ".." in path.parts or not path.parts:
            raise ValueError(f"unsafe patch path: {new_path!r}")
        paths.append(path.as_posix())
    return list(dict.fromkeys(paths))


def _change_counts(patch: str) -> dict[str, tuple[int, int, int]]:
    """Count removed, added, and hunk lines per file for conservative warnings."""
    counts: dict[str, list[int]] = {}
    current: str | None = None
    for line in patch.replace("\r\n", "\n").splitlines():
        if line.startswith("diff --git "):
            match = re.match(r"^diff --git a/(.+?) b/(.+)$", line)
            current = match.group(2) if match else None
            if current is not None:
                counts.setdefault(current, [0, 0, 0])
        elif current is not None and line.startswith("@@ "):
            counts[current][2] += 1
        elif current is not None and line.startswith("+") and not line.startswith("+++"):
            counts[current][1] += 1
        elif current is not None and line.startswith("-") and not line.startswith("---"):
            counts[current][0] += 1
    return {path: (values[0], values[1], values[2]) for path, values in counts.items()}


def _run_git_input(args: list[str], patch: str, *, cwd: Path, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    process = subprocess.Popen(
        ["git", *args], cwd=cwd, stdin=subprocess.PIPE,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    try:
        stdout_bytes, stderr_bytes = process.communicate(input=patch.encode("utf-8"), timeout=timeout)
    except subprocess.TimeoutExpired:
        process.kill()
        process.communicate()
        raise
    return subprocess.CompletedProcess(
        args, process.returncode,
        stdout_bytes.decode("utf-8", errors="replace"),
        stderr_bytes.decode("utf-8", errors="replace"),
    )


class _FunctionNames(ast.NodeVisitor):
    """Collect local bindings and loads without crossing nested scopes."""

    def __init__(self) -> None:
        self.bound: set[str] = set()
        self.loaded: set[str] = set()

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, (ast.Store, ast.Param)):
            self.bound.add(node.id)
        elif isinstance(node.ctx, ast.Load):
            self.loaded.add(node.id)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        return

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Lambda(self, node: ast.Lambda) -> None:
        return

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        return


def _removed_local_references(old_tree: ast.AST, new_tree: ast.AST, path: str) -> list[str]:
    """Flag deleted function-local bindings that remain read in that function."""
    def scopes(tree: ast.AST) -> list[tuple[str, str, int, _FunctionNames]]:
        found: list[tuple[str, str, int, _FunctionNames]] = []

        class Visitor(ast.NodeVisitor):
            def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
                visitor = _FunctionNames()
                for statement in node.body:
                    visitor.visit(statement)
                for argument in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs):
                    visitor.bound.add(argument.arg)
                if node.args.vararg:
                    visitor.bound.add(node.args.vararg.arg)
                if node.args.kwarg:
                    visitor.bound.add(node.args.kwarg.arg)
                found.append((node.name, "async" if isinstance(node, ast.AsyncFunctionDef) else "def", node.lineno, visitor))
                self.generic_visit(node)

            visit_AsyncFunctionDef = visit_FunctionDef

            def visit_ClassDef(self, node: ast.ClassDef) -> None:
                self.generic_visit(node)

        Visitor().visit(tree)
        return found

    old_scopes, new_scopes = scopes(old_tree), scopes(new_tree)
    issues: list[str] = []
    for index, (name, kind, old_lineno, old_names) in enumerate(old_scopes):
        if index >= len(new_scopes):
            continue
        new_name, new_kind, _new_lineno, new_names = new_scopes[index]
        if (name, kind) != (new_name, new_kind):
            continue
        for variable in sorted((old_names.bound - new_names.bound) & new_names.loaded):
            issues.append(f"{path}:{old_lineno}: removed local '{variable}' is still read in {name}()")
    return issues


def validate_patch(
    patch: str,
    repo_root: Path,
    *,
    apply_check: bool = True,
    max_hunks_per_file: int = 5,
    max_change_ratio: float = 0.1,
) -> ValidationResult:
    result = ValidationResult(passed=True, summary="")
    if not patch.strip():
        result.passed = False
        result.apply_errors.append("empty patch")
        result.summary = "FAILED: empty patch"
        return result

    try:
        paths = _diff_files(patch)
    except ValueError as exc:
        result.passed = False
        result.apply_errors.append(str(exc))
        result.summary = f"FAILED: invalid diff paths: {exc}"
        return result
    if not paths:
        result.passed = False
        result.apply_errors.append("no git diff file headers found")
        result.summary = "FAILED: patch contains no files"
        return result

    root = repo_root.resolve()
    counts = _change_counts(patch)
    for path, (removed, added, hunks) in counts.items():
        if hunks > max_hunks_per_file:
            result.hunk_count_warnings.append(f"{path}: {hunks} hunks (>{max_hunks_per_file})")
        original = root.joinpath(*PurePosixPath(path).parts)
        original_lines = len(original.read_text(encoding="utf-8", errors="replace").splitlines()) if original.is_file() else 0
        changed = removed + added
        if changed > 20 or (original_lines and changed / original_lines > max_change_ratio):
            ratio_text = f"{changed / original_lines:.0%}" if original_lines else "new file"
            result.over_edit_warnings.append(
                f"{path}: {changed}/{original_lines} changed lines "
                f"({ratio_text}, "
                f"threshold={max_change_ratio:.0%} or >20 changed lines)"
            )

    # Apply the diff to an isolated copy of only the named files. This checks
    # both applicability and full-file Python syntax without touching the
    # benchmark checkout or creating a Git worktree.
    try:
        with tempfile.TemporaryDirectory(prefix="cactus-patch-check-") as temp_name:
            temp_root = Path(temp_name)
            originals: dict[str, bytes] = {}
            for relative in paths:
                source = root.joinpath(*PurePosixPath(relative).parts)
                target = temp_root.joinpath(*PurePosixPath(relative).parts)
                if source.is_file():
                    originals[relative] = source.read_bytes()
                    target.parent.mkdir(parents=True, exist_ok=True)
                    # Check against canonical LF text. The prediction/evaluator
                    # pipeline normalizes patch payloads to LF, while Windows
                    # checkouts may expose CRLF worktree bytes.
                    target.write_bytes(originals[relative].replace(b"\r\n", b"\n"))
            patch_text = patch.replace("\r\n", "\n")
            checked = _run_git_input(
                ["apply", "--check", "--whitespace=nowarn", "--unidiff-zero", "-p1"], patch_text, cwd=temp_root,
            )
            if checked.returncode != 0:
                detail = (checked.stderr or checked.stdout).strip()
                result.apply_errors.append(f"git apply --check: {detail[:400]}")
            elif apply_check:
                applied = _run_git_input(
                    ["apply", "--whitespace=nowarn", "--unidiff-zero", "-p1"], patch_text, cwd=temp_root,
                )
                if applied.returncode != 0:
                    detail = (applied.stderr or applied.stdout).strip()
                    result.apply_errors.append(f"git apply: {detail[:400]}")
                else:
                    for relative in paths:
                        if relative.endswith(".py"):
                            candidate = temp_root.joinpath(*PurePosixPath(relative).parts)
                            if not candidate.is_file():
                                continue
                            try:
                                new_source = candidate.read_text(encoding="utf-8")
                                new_tree = ast.parse(new_source, filename=relative)
                                if relative in originals:
                                    old_source = originals[relative].decode("utf-8")
                                    old_tree = ast.parse(old_source, filename=relative)
                                    result.name_errors.extend(
                                        _removed_local_references(old_tree, new_tree, relative)
                                    )
                            except (SyntaxError, UnicodeDecodeError) as exc:
                                result.syntax_errors.append(
                                    f"{relative}:{getattr(exc, 'lineno', '?')}: {getattr(exc, 'msg', str(exc))}"
                                )
    except FileNotFoundError:
        result.apply_errors.append("git not found in PATH")
    except subprocess.TimeoutExpired:
        result.apply_errors.append("git apply check timed out")
    except OSError as exc:
        result.apply_errors.append(f"patch validation I/O error: {exc}")

    result.passed = not result.has_issues
    if not result.passed:
        result.summary = "FAILED: " + result.format().removeprefix("FAIL | ")
    elif result.has_warnings:
        result.summary = "PASS with warnings: " + result.format().removeprefix("PASS | ")
    else:
        result.summary = "PASS"
    return result


class PatchValidator:
    def __init__(
        self,
        *,
        apply_check: bool = True,
        max_hunks_per_file: int = 5,
        max_change_ratio: float = 0.1,
        fail_on_syntax: bool = True,
        fail_on_name_error: bool = True,
        fail_on_import_error: bool = False,
        fail_on_apply_error: bool = True,
        fail_on_over_edit: bool = False,
        fail_on_hunk_count: bool = False,
    ) -> None:
        self.apply_check = apply_check
        self.max_hunks_per_file = max_hunks_per_file
        self.max_change_ratio = max_change_ratio
        self.fail_on_syntax = fail_on_syntax
        self.fail_on_name_error = fail_on_name_error
        self.fail_on_import_error = fail_on_import_error
        self.fail_on_apply_error = fail_on_apply_error
        self.fail_on_over_edit = fail_on_over_edit
        self.fail_on_hunk_count = fail_on_hunk_count

    def validate(self, patch: str, repo_root: Path) -> ValidationResult:
        result = validate_patch(
            patch, repo_root, apply_check=self.apply_check,
            max_hunks_per_file=self.max_hunks_per_file,
            max_change_ratio=self.max_change_ratio,
        )
        blockers = (
            (result.syntax_errors and self.fail_on_syntax)
            or (result.name_errors and self.fail_on_name_error)
            or result.type_errors or result.value_errors
            or (result.import_errors and self.fail_on_import_error)
            or (result.apply_errors and self.fail_on_apply_error)
            or (result.over_edit_warnings and self.fail_on_over_edit)
            or (result.hunk_count_warnings and self.fail_on_hunk_count)
        )
        result.passed = not bool(blockers)
        return result
