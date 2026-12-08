"""Deterministic Python file/symbol unit generator."""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path

from cactus.domain.models import ContextUnit
from cactus.tokenizer.counter import TokenCounter


def _unit_id(kind: str, path: str, line: int) -> str:
    return hashlib.sha256(f"{kind}:{path}:{line}".encode()).hexdigest()[:16]


def _definition_units(
    node: ast.AST,
    *,
    text: str,
    relative: str,
    digest: str,
    counter: TokenCounter,
    scope: tuple[str, ...] = (),
) -> list[ContextUnit]:
    """Return source-positioned top-level definitions and individual methods."""
    result: list[ContextUnit] = []
    if isinstance(node, ast.ClassDef):
        kind = "class"
        name = ".".join((*scope, node.name))
        children = (*scope, node.name)
    elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        kind = "function"
        name = ".".join((*scope, node.name))
        children = scope
    else:
        return result

    segment = ast.get_source_segment(text, node)
    if segment:
        start = int(node.lineno)
        end = int(getattr(node, "end_lineno", node.lineno))
        result.append(
            ContextUnit(
                _unit_id(kind, relative, start),
                kind,
                relative,
                counter.count(segment),
                segment,
                name,
                start,
                end,
                digest,
                {"tokenizer_id": counter.tokenizer_id, "tokenizer_exact": counter.exact},
            )
        )

    # Only class bodies add a qualifier; nested functions are not treated as
    # class methods and remain available as their own local definitions.
    next_scope = children if isinstance(node, ast.ClassDef) else scope
    for child in getattr(node, "body", ()):
        if isinstance(child, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            result.extend(
                _definition_units(
                    child,
                    text=text,
                    relative=relative,
                    digest=digest,
                    counter=counter,
                    scope=next_scope,
                )
            )
    return result


def generate_units(root: Path, *, token_counter: TokenCounter | None = None) -> list[ContextUnit]:
    """Generate stable file, top-level symbol, and qualified method units.

    Unsupported or unreadable files are skipped by policy and returned as no
    units; callers should separately record parser failures in telemetry.
    """
    units: list[ContextUnit] = []
    counter = token_counter or TokenCounter()
    for path in sorted(root.rglob("*.py")):
        if any(part in {".git", ".venv", "node_modules"} for part in path.parts):
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError, SyntaxError):
            continue
        try:
            tree = ast.parse(text, filename=path.as_posix())
        except SyntaxError:
            # Keep the file unit available when only symbol parsing fails;
            # repository indexing records the parser failure separately.
            tree = None
        relative = path.relative_to(root).as_posix()
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        units.append(
            ContextUnit(
                _unit_id("file", relative, 1),
                "file",
                relative,
                counter.count(text),
                text,
                snapshot_hash=digest,
                provenance={"tokenizer_id": counter.tokenizer_id, "tokenizer_exact": counter.exact},
            )
        )
        for node in tree.body if tree is not None else ():
            if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                units.extend(
                    _definition_units(
                        node,
                        text=text,
                        relative=relative,
                        digest=digest,
                        counter=counter,
                    )
                )
    return units
