"""Lite-50 v3.0 完整性验证器（工程验证与生产完全相同）.

四层检测架构：
Layer 1: 正则快速排除（毫秒级）
Layer 2: AST 解析验证（Python 语句完整性）
Layer 3: 括号/引号双栈匹配（结构完整性）
Layer 4: 控制流完整性（if/for/try 块完整性）
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
import re
import textwrap
from typing import Optional


@dataclass
class ValidationResult:
    is_complete: bool
    score: int                              # 0-100 完整性分数
    error_type: Optional[str] = None        # 错误类型
    error_detail: Optional[str] = None      # 详细错误信息
    layer: int = 0                          # 检测到错误的层（1-4）
    suggestions: list[str] = field(default_factory=list)


class CompletenessValidator:
    """完整性四层验证器.

    分数计算（总分 100）：
    - Layer 1 (正则): 通过 +10
    - Layer 2 (AST):   通过 +30，不完整 +5
    - Layer 3 (括号):  平衡 +30，部分不匹配 +15
    - Layer 4 (控制流):完整 +30，部分缺失 +10
    """

    INCOMPLETE_PATTERNS = [
        r"^\s*(if|elif|else|for|while|try|with|def|class)\s*[^\s:]*(?![:])\s*$",
        r"^\s*return\s*$",
        r"^\s*raise\s*$",
        r"^\s*(import|from)\s*$",
    ]

    BRACKET_PAIRS = {"(": ")", "[": "]", "{": "}"}

    def __init__(self, min_statement_length: int = 3):
        self.min_statement_length = min_statement_length
        self._compile_patterns()

    def _compile_patterns(self) -> None:
        self._incomplete_re = [
            re.compile(p, re.MULTILINE) for p in self.INCOMPLETE_PATTERNS
        ]

    def validate(self, replacement: str) -> ValidationResult:
        """主验证入口：执行四层检测."""
        if not replacement or not replacement.strip():
            return ValidationResult(False, 0, "empty_input", "输入为空", 1)

        replacement = textwrap.dedent(replacement.replace("\r\n", "\n").replace("\r", "\n")).strip()

        # Layer 1: 正则快速排除
        layer1_score, layer1_fail = self._layer1_regex_check(replacement)
        if layer1_fail:
            return ValidationResult(
                False,
                layer1_score,
                "regex_obvious_incomplete",
                layer1_fail,
                1,
                self._get_suggestions(replacement, "regex"),
            )

        # Layer 2: AST 解析验证
        layer2_score, layer2_result = self._layer2_ast_check(replacement)
        if layer2_result.get("error"):
            return ValidationResult(
                False,
                layer1_score + layer2_score,
                "ast_parse_error",
                layer2_result["error"],
                2,
                self._get_suggestions(replacement, "ast"),
            )

        # Layer 3: 括号/引号双栈匹配
        layer3_score, layer3_result = self._layer3_bracket_check(replacement)
        if layer3_result.get("error"):
            return ValidationResult(
                False,
                layer1_score + layer2_score + layer3_score,
                "bracket_mismatch",
                layer3_result["error"],
                3,
                self._get_suggestions(replacement, "bracket"),
            )

        # Layer 4: 控制流完整性
        layer4_score, layer4_result = self._layer4_control_flow_check(replacement)
        if layer4_result.get("error"):
            return ValidationResult(
                False,
                layer1_score + layer2_score + layer3_score + layer4_score,
                "control_flow_incomplete",
                layer4_result["error"],
                4,
                self._get_suggestions(replacement, "control_flow"),
            )

        total_score = layer1_score + layer2_score + layer3_score + layer4_score
        return ValidationResult(True, total_score, layer=4)

    def _layer1_regex_check(self, text: str) -> tuple[int, Optional[str]]:
        """Layer 1: 正则快速排除."""
        stripped = text.strip()
        if stripped in (")", "]", "}", ":", ",", "+", "-", "*", "/", "\\", "%"):
            return 0, f"单字符非完整语句: '{stripped}'"

        for pattern_re in self._incomplete_re:
            match = pattern_re.search(text)
            if match:
                matched = match.group(0).strip()
                if matched in ("return", "raise") and text.strip() in ("return", "raise"):
                    return 0, f"检测到不完整模式: '{matched}'"
                # 如果整段代码能被完整解析为 AST 树，则跳过行首正则误判
                try:
                    ast.parse(text)
                    continue
                except SyntaxError:
                    try:
                        ast.parse(textwrap.dedent(text))
                        continue
                    except SyntaxError:
                        return 0, f"检测到不完整模式: '{matched}'"
        return 10, None

    def _layer2_ast_check(self, text: str) -> tuple[int, dict]:
        """Layer 2: AST 解析验证."""
        if len(text) < self.min_statement_length:
            return 0, {"error": f"内容过短（{len(text)} 字符 < {self.min_statement_length}）"}

        try:
            try:
                tree = ast.parse(text)
            except SyntaxError:
                tree = ast.parse(textwrap.dedent(text))
            statements = [n for n in ast.walk(tree) if isinstance(n, ast.stmt)]
            if not statements:
                return 0, {"error": "AST 解析成功但没有检测到语句结构"}

            expr_only = all(isinstance(n, ast.Expr) for n in tree.body)
            if expr_only and len(tree.body) == 1:
                # 检查单个简单常数或裸变量名是否不是合格的修复语句
                value_node = tree.body[0].value
                if isinstance(value_node, (ast.Constant, ast.Name)):
                    return 5, {"error": "内容仅为裸表达式，不是有效 Python 语句"}

            return 30, {"ok": True}

        except SyntaxError as e:
            return 0, {"error": f"AST 语法错误: {e.msg} (行 {e.lineno})"}
        except Exception as e:
            return 0, {"error": f"AST 解析异常: {str(e)}"}

    def _layer3_bracket_check(self, text: str) -> tuple[int, dict]:
        """Layer 3: 括号/引号双栈匹配."""
        # 如果整段代码能被完整解析为 AST 树，说明语法、括号、引号在 Python 编译器层面已完全合法
        try:
            ast.parse(text)
            return 30, {"ok": True}
        except SyntaxError:
            try:
                ast.parse(textwrap.dedent(text))
                return 30, {"ok": True}
            except SyntaxError:
                pass
            pass

        stack: list[str] = []
        in_single_quote = False
        in_double_quote = False
        escaped = False

        for i, ch in enumerate(text):
            if escaped:
                escaped = False
                continue

            if ch == "\\":
                escaped = True
                continue

            if ch == "'" and not in_double_quote:
                in_single_quote = not in_single_quote
                continue
            if ch == '"' and not in_single_quote:
                in_double_quote = not in_double_quote
                continue

            if in_single_quote or in_double_quote:
                continue

            if ch in self.BRACKET_PAIRS:
                stack.append(ch)
            elif ch in ")}]":
                if not stack:
                    return 0, {"error": f"多余的右括号 '{ch}'"}
                last = stack.pop()
                expected = self.BRACKET_PAIRS.get(last)
                if expected != ch:
                    return 0, {"error": f"括号不匹配: 期望 '{expected}' 但遇到 '{ch}'"}

        if in_single_quote or in_double_quote:
            quote_type = "单引号" if in_single_quote else "双引号"
            return 15, {"error": f"存在未闭合的{quote_type}"}

        if stack:
            unclosed = stack[-1]
            return 15, {"error": f"有 {len(stack)} 个未闭合的括号 '{unclosed}'", "unclosed_stack": stack}

        return 30, {"ok": True}

    def _layer4_control_flow_check(self, text: str) -> tuple[int, dict]:
        """Layer 4: 控制流完整性检测."""
        try:
            tree = ast.parse(text)
        except SyntaxError:
            return 10, {"warning": "AST 解析失败，跳过控制流检查"}

        for node in ast.walk(tree):
            lineno = getattr(node, "lineno", 0)

            if isinstance(node, ast.ExceptHandler):
                if not node.body:
                    return 10, {"error": f"except 块没有语句体（行 {lineno}）", "unclosed_block": "except"}

            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if not node.body:
                    return 10, {"error": f"函数 '{node.name}' 没有函数体（行 {lineno}）", "unclosed_block": f"def {node.name}"}

            elif isinstance(node, ast.ClassDef):
                if not node.body:
                    return 10, {"error": f"类 '{node.name}' 没有类体（行 {lineno}）", "unclosed_block": f"class {node.name}"}

            elif isinstance(node, (ast.If, ast.For, ast.While, ast.With, ast.Try)):
                if not node.body:
                    return 10, {"error": f"{type(node).__name__} 结构没有语句体（行 {lineno}）", "unclosed_block": type(node).__name__.lower()}

        return 30, {"ok": True}

    def _get_suggestions(self, text: str, error_type: str) -> list[str]:
        """根据错误类型生成修复建议."""
        suggestions = {
            "regex": ["输出的语句不完整，请补充为完整的 Python 语句"],
            "ast": ["语法错误：请检查语句是否完整，确保以完整表达式结尾"],
            "bracket": ["括号或引号未配对：请检查所有括号、引号是否成对"],
            "control_flow": ["控制流块不完整：确保 if/for/while/def/class 都有完整的 body"],
        }
        return suggestions.get(error_type, ["请重新检查输出的完整性"])


def validate_statement_completeness(replacement: str) -> ValidationResult:
    """便捷调用接口：验证单条语句完整性."""
    return CompletenessValidator().validate(replacement)
