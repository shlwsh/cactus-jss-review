"""Source-derived invariants for atomic sequence-ordering repairs.

This profile is inferred from a static binary helper and its iterating callers.
It uses synthetic sequences, never benchmark tests or task identifiers.
"""

from __future__ import annotations

import ast
import builtins
import copy
from collections import Counter
import hashlib
import importlib
import inspect
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import warnings
from typing import Any, Sequence

from cactus.context.repair_sites import RepairSite


def _profile(edits: Sequence[tuple[RepairSite, str]], root: Path) -> dict[str, Any] | None:
    if not edits:
        return None
    if len({site.path for site, _ in edits}) != 1 or any(site.kind != "function_definition" for site, _ in edits):
        return None
    source_bytes = (root / edits[0][0].path).read_bytes()
    site_digest = hashlib.sha256(source_bytes.decode("utf-8").replace("\r\n", "\n").encode("utf-8")).hexdigest()
    if any(site.source_sha256 != site_digest for site, _ in edits):
        raise ValueError("source contract hash changed before validation")
    source = ast.parse(source_bytes.decode("utf-8"))
    original = {}
    owner = None
    for cls in (node for node in ast.walk(source) if isinstance(node, ast.ClassDef)):
        matches = {site.site_id: node for site, _ in edits for node in cls.body
                   if isinstance(node, ast.FunctionDef) and node.lineno == site.line}
        if len(matches) == len(edits):
            owner, original = cls, matches
            break
    if owner is None:
        return None
    helpers = [node for node in original.values()
               if len(node.args.args) == 2 and node.args.vararg is None
               and any(isinstance(d, ast.Name) and d.id == "staticmethod" for d in node.decorator_list)]
    if len(helpers) != 1:
        return None
    helper = helpers[0]
    coupled = {node.name for node in owner.body if isinstance(node, ast.FunctionDef)
               and (node is helper or any(isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                                          and call.func.attr == helper.name for call in ast.walk(node)))}
    if coupled != {node.name for node in original.values()}:
        return None
    callers = []
    for node in original.values():
        if node is helper:
            continue
        if not any(isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                   and n.func.attr == helper.name for n in ast.walk(node)):
            return None
        fields = {n.attr for n in ast.walk(node) if isinstance(n, ast.Attribute)
                  and isinstance(n.value, ast.Name) and n.value.id == "self" and n.attr != helper.name}
        if len(fields) != 1 or len(node.args.args) != 1:
            return None
        storage = next(iter(fields))
        calls = [n for n in ast.walk(node) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                 and n.func.attr == helper.name]
        grouped = any(isinstance(n, ast.DictComp) for n in ast.walk(node))
        if grouped:
            comp = next(n for n in ast.walk(node) if isinstance(n, ast.DictComp))
            group_key = comp.key.id if isinstance(comp.key, ast.Name) else None
            aggregation = {"shape": "mapping_by_group_key", "group_key": group_key,
                           "input_collection": "self." + storage,
                           "source_values": "each original mapping's value for the key, including empty values",
                           "call_count": "one helper call per output key"}
        else:
            aggregation = {"shape": "sequence", "input_collection": "self." + storage,
                           "source_values": "every original sequence in the stored collection",
                           "call_count": "one helper call for the complete collection"}
        callers.append({"method": node.name, "storage": storage,
                        "site_id": next(sid for sid, value in original.items() if value is node),
                        "mapping": grouped,
                        "aggregation_contract": aggregation,
                        "source_helper_calls": len(calls),
                        "property": any(isinstance(d, ast.Name) and d.id == "property" for d in node.decorator_list)})
    prefix = ""
    warning_category = None
    for call in ast.walk(helper):
        if isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute) and call.func.attr == "warn" and call.args:
            literals = [n.value for n in ast.walk(call.args[0]) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
            if literals:
                prefix = literals[0].split("%", 1)[0]
            if len(call.args) > 1 and isinstance(call.args[1], ast.Name):
                warning_category = call.args[1].id
            break
    if not callers or not any(word in prefix.lower() for word in ("order", "sequence")):
        return None
    imports = []
    warning_types = []
    for node in source.body:
        if isinstance(node, ast.Import) and all(n.name.split(".")[0] in sys.stdlib_module_names for n in node.names):
            imports.append(node)
        elif isinstance(node, ast.ImportFrom) and not node.level and node.module and node.module.split(".")[0] in sys.stdlib_module_names:
            imports.append(node)
        elif isinstance(node, ast.ClassDef) and any(isinstance(b, ast.Name) and isinstance(getattr(builtins, b.id, None), type)
                                                   and issubclass(getattr(builtins, b.id), Warning) for b in node.bases):
            warning_types.append(node)
    methods = []
    for site, replacement in edits:
        parsed = ast.parse(replacement)
        if len(parsed.body) != 1 or not isinstance(parsed.body[0], ast.FunctionDef):
            raise ValueError("ordering profile requires complete function replacements")
        method = parsed.body[0]
        if method.name != original[site.site_id].name:
            raise ValueError("ordering profile requires preserving source-owned method names")
        method.decorator_list = original[site.site_id].decorator_list
        methods.append(method)
    # Keep original constructor/state and unedited methods. This remains a
    # fast subject; real-module imports/decorators require a project runtime.
    changed = {method.name: method for method in methods}
    body = [changed.get(node.name, node) if isinstance(node, ast.FunctionDef) else node for node in owner.body]
    subject = ast.ClassDef(name=owner.name, bases=[], keywords=[], body=body, decorator_list=[])
    constants = []
    for node in source.body:
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            try:
                ast.literal_eval(node.value)
            except (ValueError, TypeError):
                continue
            constants.append(node)
    program = ast.fix_missing_locations(ast.Module(body=[*imports, *constants, *warning_types, subject], type_ignores=[]))
    code = ast.unparse(program)
    return {"code": code, "class": owner.name, "helper": helper.name, "callers": callers,
            "warning_prefix": prefix, "warning_category": warning_category,
            "helper_site_id": next(sid for sid, node in original.items() if node is helper),
            "source_file_sha256": hashlib.sha256((root / edits[0][0].path).read_bytes()).hexdigest(),
            "excluded_class_decorators": [ast.unparse(node) for node in owner.decorator_list],
            "excluded_bases": [ast.unparse(node) for node in owner.bases],
            "seed": 211, "dag_count": 400,
            "source_sha256": hashlib.sha256(code.encode("utf-8")).hexdigest()}


def build_sequence_ordering_contract(sites: Sequence[RepairSite], root: Path, issue_text: str) -> dict[str, Any]:
    """Freeze sourced facts and explicitly separate optional policies."""
    profile = _profile([(site, site.old_statement) for site in sites], root)
    if profile is None:
        raise ValueError("profile_unsupported: incomplete source aggregation group")
    if not any(word in issue_text.lower() for word in ("order", "sequence", "dependency")):
        raise ValueError("profile_unsupported: no public ordering requirement")
    helper = profile["helper_site_id"]
    callers = {row["site_id"]: row for row in profile["callers"]}
    return {"schema_version": "1.0", "profile": "original_sequence_constraints",
            "source_sha256": profile["source_file_sha256"],
            "issue_sha256": hashlib.sha256(issue_text.encode()).hexdigest(),
            "owner": profile["class"], "helper_name": profile["helper"],
            "helper_site_id": helper, "helper_interface": "staticmethod_varargs_no_receiver",
            "value_domain": "hashable; unhashable inputs are unsupported by this oracle",
            "members": [{"site_id": site.site_id, "path": site.path, "span": [site.line, site.end_line],
                         "symbol": site.symbol, "binding": "staticmethod" if site.site_id == helper else "instance",
                         "role": "helper" if site.site_id == helper else "caller",
                         "storage": callers.get(site.site_id, {}).get("storage"),
                         "aggregation_contract": callers.get(site.site_id, {}).get("aggregation_contract"),
                         "dependencies": [] if site.site_id == helper else [helper]} for site in sites],
            "obligations": ["asset_universe", "original_edges", "input_unchanged", "cycle_warning",
                            "warning_category_prefix_dynamic", "determinism", "caller_original_inputs"],
            "policies": {"tie_order": "record_only", "single_input_deduplication": "record_only",
                         "warning_full_text": "not_frozen"},
            "adv_decisions": {"ADV-01": "source category/prefix and dynamic conflict values; no exact text",
                              "ADV-02": "single-input multiplicity is not a hard requirement",
                              "ADV-03": "original edges hard; first-seen tie policy recorded",
                              "ADV-04": "declared hashable domain; unsupported is not candidate failure",
                              "ADV-05": "public issue plus complete AST helper/caller group",
                              "ADV-06": "fast subject explicit; real-module runtime integration required"},
            "validation_scope": "fast_source_subject; real_module_integration_required",
            "excluded_class_decorators": profile["excluded_class_decorators"],
            "excluded_bases": profile["excluded_bases"]}


def validate_ordering_member(contract: dict[str, Any], site_id: str, replacement: str) -> list[dict[str, Any]]:
    """Enforce the frozen interface; never manufacture a replacement."""
    row = next(row for row in contract["members"] if row["site_id"] == site_id)
    try:
        tree = ast.parse(replacement)
        node = tree.body[0]
        assert len(tree.body) == 1 and isinstance(node, ast.FunctionDef)
        assert node.name == row["symbol"].rpartition(".")[2]
        if row["role"] == "helper":
            assert node.args.vararg and not node.args.args and not node.args.posonlyargs
        else:
            calls = [n for n in ast.walk(node) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                     and n.func.attr == contract["helper_name"]]
            assert calls and all(any(isinstance(arg, ast.Starred) for arg in call.args) for call in calls)
        return []
    except (SyntaxError, AssertionError, IndexError) as exc:
        return [{"case": "member_interface", "obligation_id": "member_interface:" + site_id,
                 "classification": "contract_violation", "site_ids": [site_id],
                 "error": str(exc) or "preserve definition name/binding; helper uses *sequences without self; callers pass original sequences together"}]


def _check_profile(profile: dict[str, Any], namespace: dict[str, Any] | None = None) -> dict[str, Any]:
    real_module = namespace is not None
    if namespace is None:
        namespace = {"warnings": warnings}
        exec(compile(profile["code"], "<ordering-candidate>", "exec"), namespace)
    subject = namespace[profile["class"]]
    merge = getattr(subject, profile["helper"])
    failures = []
    policies = []
    outcomes = []
    checked = 0

    def case(name, function):
        nonlocal checked
        checked += 1
        try:
            function()
        except Exception as exc:
            caller = next((row for row in profile["callers"] if name.endswith(row["method"])), None)
            helper_failed = ("caller_original_inputs" not in str(exc) and
                             any(profile["helper_site_id"] in row["site_ids"] for row in failures))
            site_ids = ([profile["helper_site_id"]] if caller is None else
                        [profile["helper_site_id"], caller["site_id"]] if helper_failed else [caller["site_id"]])
            classification = ("profile_unsupported" if isinstance(exc, (NameError, ImportError)) else
                              "asset_loss" if "lost/" in str(exc) or "discarded" in str(exc) else "contract_violation")
            failures.append({"case": name, "obligation_id": name, "classification": classification,
                             "site_ids": site_ids, "error": f"{type(exc).__name__}: {exc}"})

    def ordered(lists, *, expected=None, cyclic=False):
        before = [list(values) for values in lists]
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            result = merge(*lists)
        unique = set().union(*(set(values) for values in lists))
        assert isinstance(result, list), "source list return contract changed"
        assert set(result) == unique, f"lost/added values: inputs={lists!r}, actual={result!r}"
        if len(lists) != 1:
            assert len(result) == len(unique), f"lost/duplicated values: inputs={lists!r}, actual={result!r}"
        assert lists == before, "original inputs were mutated"
        if cyclic:
            assert caught, f"missing warning for full-graph cycle: {lists!r}"
            category = namespace.get(profile.get("warning_category"), getattr(builtins, profile.get("warning_category") or "", None))
            assert category is None or any(issubclass(item.category, category) for item in caught), "source warning category changed"
            prefix = profile["warning_prefix"]
            assert not prefix or any(str(item.message).startswith(prefix) for item in caught), "source diagnostic prefix lost"
            # Diagnostic representation is not an issue contract. Check real
            # conflict values, including renamed assets, without forcing repr.
            cycle_values = {value for seq in lists for value in seq if str(value).startswith("asset_")}
            assert not cycle_values or any(all(str(value) in str(item.message) for value in cycle_values)
                                           for item in caught), "dynamic conflict values missing from diagnostic"
        else:
            assert not caught, f"spurious warning on compatible original inputs: {lists!r}"
            position = {item: index for index, item in enumerate(result)}
            assert all(a == b or position[a] < position[b] for values in lists for a, b in zip(values, values[1:])), f"original ordering constraint violated: inputs={lists!r}, actual={result!r}"
        if expected is not None:
            if result != expected:
                policies.append({"classification": "policy_mismatch", "policy": "first_seen_or_multiplicity",
                                 "expected": expected, "actual": result})
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            repeated = merge(*lists)
        assert repeated == result, "result is nondeterministic on identical input"
        outcomes.append(result)

    samples = (
        ("empty", [[], []], []),
        ("two_input_compatibility", [[1, 3], [2, 3]], [1, 2, 3]),
        ("independent_input_stability", [["a", "b"], ["c", "d"]], list("abcd")),
        ("original_inputs_not_intermediate_constraints", [["c"], ["a"], ["a", "b", "c"]], list("abc")),
        ("consecutive_duplicates", [["a", "a", "b"], ["b", "c"]], list("abc")),
        ("mixed_hashable_values", [[1, "x"], ["x", 2]], [1, "x", 2]),
        ("zero_inputs", [], []),
        ("single_input", [["z", "a"]], ["z", "a"]),
        ("single_input_duplicates", [["z", "z", "a"]], ["z", "a"]),
        ("nonlexical_independent_stability", [["z", "y"], ["b", "a"]], list("zyba")),
        ("incomparable_independent_values", [[1, "x"], [2, "y"]], [1, "x", 2, "y"]),
        ("newly_ready_first_seen_rank", [["z", "a"], ["b"]], list("zab")),
    )
    for name, values, expected in samples:
        case(name, lambda values=values, expected=expected: ordered(values, expected=expected))
    for name, values in (("two_input_cycle", [["a", "b"], ["b", "a"]]),
                         ("initially_empty_ready_cycle", [["a", "b"], ["b", "c"], ["c", "a"]]),
                         ("cycle_after_independent_prefix", [["z"], ["a", "b"], ["b", "c"], ["c", "a"]])):
        case(name, lambda values=values: ordered(values, cyclic=True))
    for suffix in ("original", "renamed"):
        values = [[f"asset_{suffix}_left", f"asset_{suffix}_right"],
                  [f"asset_{suffix}_right", f"asset_{suffix}_left"]]
        case("dynamic_cycle_" + suffix, lambda values=values: ordered(values, cyclic=True))
    rng = random.Random(profile["seed"])
    for index in range(profile["dag_count"]):
        universe = list("abcdefgh")
        rng.shuffle(universe)
        values = [[value for value in universe if rng.random() < .6] for _ in range(rng.randrange(2, 6))]
        # Record first-seen policy separately from the original graph edges.
        nodes = list(dict.fromkeys(value for seq in values for value in seq))
        edges = {(a, b) for seq in values for a, b in zip(seq, seq[1:]) if a != b}
        remaining = set(nodes)
        expected = []
        while remaining:
            value = next(node for node in nodes if node in remaining
                         and not any(b == node and a in remaining for a, b in edges))
            expected.append(value)
            remaining.remove(value)
        case(f"dag_{index}", lambda values=values, expected=expected: ordered(values, expected=expected))
    for caller in profile["callers"]:
        def check_caller(caller=caller):
            instance = subject.__new__(subject)
            originals = [["c"], ["a"], ["a", "b", "c"]]
            if caller["mapping"]:
                storage = [{"primary": originals[0]}, {"primary": originals[1]},
                           {"primary": originals[2], "secondary": ["p"]}, {}]
                expected = {"primary": list("abc"), "secondary": ["p"]}
            else:
                storage = originals + [[]]
                expected = list("abc")
            setattr(instance, caller["storage"], storage)
            before = copy.deepcopy(storage)
            invocations = []
            def observed_merge(*sequences):
                forwarded = [seq if isinstance(seq, (list, tuple)) else list(seq) for seq in sequences]
                invocations.append([list(seq) for seq in forwarded])
                return merge(*forwarded)
            setattr(subject, profile["helper"], staticmethod(observed_merge))
            try:
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter("always")
                    value = getattr(instance, caller["method"])
                    actual = value if caller["property"] else value()
            finally:
                setattr(subject, profile["helper"], staticmethod(merge))
            required = ([[bucket.get(key, []) for bucket in storage] for key in expected]
                        if caller["mapping"] else [storage])
            observed_groups = Counter(tuple(sorted((tuple(seq) for seq in group if seq), key=repr)) for group in invocations)
            required_groups = Counter(tuple(sorted((tuple(seq) for seq in group if seq), key=repr)) for group in required)
            assert observed_groups == required_groups, (
                "caller_original_inputs: call helper once per output group with all original stored sequences; "
                f"required={required!r}, observed={invocations!r}")
            assert actual == expected, f"caller discarded or synthesized original inputs: expected={expected!r}, actual={actual!r}"
            assert not caught, "caller introduced artificial ordering conflicts"
            repeated = getattr(instance, caller["method"])
            assert (repeated if caller["property"] else repeated()) == actual, "repeat property access changed result"
            assert storage == before, "caller mutated original stored inputs"
        case("caller_" + caller["method"], check_caller)
        case("repeat_caller_" + caller["method"], check_caller)
        def empty_caller(caller=caller):
            instance = subject.__new__(subject)
            setattr(instance, caller["storage"], [{}] if caller["mapping"] else [[]])
            value = getattr(instance, caller["method"])
            actual = value if caller["property"] else value()
            assert actual == ({} if caller["mapping"] else []), "empty caller return contract changed"
        case("empty_caller_" + caller["method"], empty_caller)
    unsupported = any(row["classification"] == "profile_unsupported" for row in failures)
    return {"status": "profile_unsupported" if unsupported else "failed" if failures else "passed", "checked": checked,
            "seed": profile["seed"], "source_sha256": profile["source_sha256"],
            "behavior_fingerprint": hashlib.sha256(json.dumps(outcomes, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
            "failure_count": len(failures), "failures": failures, "policy_mismatches": policies,
            "validation_scope": "real_module_import" if real_module else "fast_source_subject; not real module import",
            "unsupported_domains": ["unhashable inputs"],
            "excluded_class_decorators": profile["excluded_class_decorators"],
            "excluded_bases": profile["excluded_bases"]}


def validate_sequence_ordering_group(
    edits: Sequence[tuple[RepairSite, str]], repo_root: Path, *, scratch_root: Path | None = None,
    timeout_sec: int = 8,
) -> dict[str, Any]:
    """Run inferred ordering invariants in a bounded child with no credentials."""
    try:
        profile = _profile(edits, repo_root)
    except (SyntaxError, ValueError) as exc:
        return {"status": "profile_unsupported", "classification": "profile_unsupported", "reason": str(exc)}
    if profile is None:
        return {"status": "not_applicable", "reason": "no source-owned static ordering helper/caller profile"}
    parent = scratch_root or Path(tempfile.gettempdir())
    parent.mkdir(parents=True, exist_ok=True)
    environment = {key: os.environ[key] for key in ("SystemRoot", "WINDIR", "PATH", "LANG") if key in os.environ}
    environment["PYTHONPATH"] = str(Path(__file__).resolve().parents[2])
    try:
        with tempfile.TemporaryDirectory(prefix="cactus-ordering-", dir=parent) as directory:
            completed = subprocess.run(
                [sys.executable, "-m", "cactus.validation.sequence_ordering", "--worker"],
                input=json.dumps(profile), text=True, capture_output=True, timeout=timeout_sec,
                cwd=directory, env={**environment, "PYTHONHASHSEED": "17"}, check=False,
            )
            report = json.loads(completed.stdout) if completed.returncode == 0 else None
            if report and report["status"] == "passed":
                repeated = subprocess.run(
                    [sys.executable, "-m", "cactus.validation.sequence_ordering", "--worker"],
                    input=json.dumps(profile), text=True, capture_output=True, timeout=timeout_sec,
                    cwd=directory, env={**environment, "PYTHONHASHSEED": "61"}, check=False,
                )
                second = json.loads(repeated.stdout) if repeated.returncode == 0 else {}
                report["determinism_runs"] = 2
                report["total_case_executions"] = report["checked"] + second.get("checked", 0)
                if second.get("status") != "passed" or second.get("behavior_fingerprint") != report["behavior_fingerprint"]:
                    report["status"] = "failed"
                    report["failures"].append({"case": "cross_process_determinism", "obligation_id": "determinism",
                                               "classification": "contract_violation", "site_ids": [profile["helper_site_id"]],
                                               "error": "identical original inputs changed behavior across hash seeds"})
                    report["failure_count"] = len(report["failures"])
        if completed.returncode:
            return {"status": "validator_error", "source_sha256": profile["source_sha256"],
                    "failure_count": 1,
                    "failures": [{"case": "isolated_execution", "classification": "validator_error",
                                  "error": completed.stderr[-1200:]}]}
        return report
    except (subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
        classification = "contract_violation" if isinstance(exc, subprocess.TimeoutExpired) else "validator_error"
        return {"status": "failed" if classification == "contract_violation" else "validator_error",
                "source_sha256": profile["source_sha256"], "failure_count": 1,
                "failures": [{"case": "isolated_execution", "classification": classification,
                              "error": type(exc).__name__}]}


def export_runtime_worker() -> str:
    """Export the same oracle for older project Python runtimes (3.6+).

    Only annotations are removed. The subject is imported from the real
    candidate repository, with its decorators, bases and dependencies intact.
    """
    tree = ast.parse(inspect.getsource(_check_profile))
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            node.returns = None
            for arg in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs):
                arg.annotation = None
            for arg in (node.args.vararg, node.args.kwarg):
                if arg:
                    arg.annotation = None
    class RemoveAnnotations(ast.NodeTransformer):
        def visit_AnnAssign(self, node):
            return ast.copy_location(ast.Assign(targets=[node.target], value=node.value or ast.Constant(None)), node)
    tree = ast.fix_missing_locations(RemoveAnnotations().visit(tree))
    return ("import builtins, copy, hashlib, importlib, json, random, sys, warnings\nfrom collections import Counter\n"
            + ast.unparse(tree) + "\n"
            + "profile = json.load(sys.stdin)\n"
            + "try:\n"
            + "    report = _check_profile(profile, vars(importlib.import_module(profile['module'])))\n"
            + "except Exception as exc:\n"
            + "    report = {'status': 'profile_unsupported' if isinstance(exc, (NameError, ImportError)) else 'validator_error', 'error': type(exc).__name__ + ': ' + str(exc)}\n"
            + "print(json.dumps(report))\n"
            + "sys.exit(0 if report['status'] == 'passed' else 2)\n")


if __name__ == "__main__":
    try:
        worker_profile = json.load(sys.stdin)
        module_namespace = None
        if "--module-worker" in sys.argv:
            module_namespace = vars(importlib.import_module(worker_profile["module"]))
        print(json.dumps(_check_profile(worker_profile, module_namespace)))
    except Exception as exc:
        print(json.dumps({"status": "profile_unsupported" if isinstance(exc, (NameError, ImportError)) else "validator_error",
                          "failure_count": 1,
                          "failures": [{"case": "profile_execution", "error": f"{type(exc).__name__}: {exc}"}]}))
