"""Lite-50 v3.0 截断检测器（针对 JSON 包装及纯代码做严格而准确的截断检测）."""

from __future__ import annotations

import ast
import json
import re
from typing import Optional


def detect_truncation(
    output: str,
    max_tokens: int = 8192,
    expected_fields: Optional[list[str]] = None,
) -> tuple[bool, str]:
    """检测输出是否被截断.

    Returns:
        (is_truncated, reason_message)
    """
    if not output:
        return False, ""

    stripped = output.strip()

    # 0. 优先检测 Python 代码完整性：如果代码本身（或 NEW: 后代码）能被完整解析为 AST，绝非截断
    code_to_check = stripped
    m_new = re.search(r"(?:^|\n)\s*NEW:\s*(.+)", stripped, re.DOTALL)
    if m_new:
        code_to_check = m_new.group(1).strip()
    else:
        m_code = re.search(r"```(?:python)?\s*\n?(.*?)\n?```", stripped, re.DOTALL)
        if m_code:
            code_to_check = m_code.group(1).strip()

    import textwrap
    try:
        ast.parse(textwrap.dedent(code_to_check))
        # 只要能被完整解析且不是裸悬挂操作符结尾，说明代码本身语法完整闭合
        if not code_to_check.strip().endswith(("+", "-", "*", "/", "\\", ",")):
            return False, ""
    except SyntaxError:
        pass

    # 1. 尝试检测是否为 JSON 包装格式（仅当文本明显呈现 JSON 结构时）
    clean = re.sub(r"^```(?:json)?\s*", "", stripped)
    is_json_like = clean.startswith("{") or clean.startswith("[") or '"replacements"' in stripped or '"edits"' in stripped

    if is_json_like:
        open_char = "{" if (clean.startswith("{") or '"' in stripped) else "["
        close_char = "}" if open_char == "{" else "]"
        json_start = stripped.find(open_char)
        if json_start != -1:
            json_end = stripped.rfind(close_char)
            if json_end == -1 or json_end <= json_start:
                return True, f"JSON 缺少闭合的 '{close_char}'，疑似输出截断"
            candidate_json = stripped[json_start : json_end + 1]
            try:
                parsed = json.loads(candidate_json)
                if expected_fields and isinstance(parsed, dict):
                    missing = [f for f in expected_fields if f not in parsed]
                    if missing:
                        return True, f"JSON 缺少预期字段: {', '.join(missing)}，疑似截断"
                if isinstance(parsed, dict):
                    reps = parsed.get("replacements") or parsed.get("edits")
                    if isinstance(reps, list):
                        for item in reps:
                            if isinstance(item, dict):
                                code = item.get("replacement")
                                if isinstance(code, str):
                                    c_stripped = code.strip()
                                    if c_stripped.endswith(("+", "-", "*", "/", "\\")):
                                        return True, f"代码片段以运算符 '{c_stripped[-1]}' 结尾，疑似截断"
                return False, ""
            except json.JSONDecodeError as e:
                return True, f"JSON 语法解析失败（疑似截断）: {e.msg}"

    # 2. 非 JSON 格式（如纯 Python 代码或 diff 文本）
    # 指标 1: 以不完整符号结尾
    if stripped.endswith(("+", "-", "*", "/", ",", "\\")):
        return True, f"以运算符/分隔符 '{stripped[-1]}' 结尾，疑似截断"

    # 指标 2: 括号匹配检验
    bracket_map = {")": "(", "]": "[", "}": "{"}
    stack = []
    for ch in stripped:
        if ch in "([{":
            stack.append(ch)
        elif ch in ")]}":
            if stack and stack[-1] == bracket_map[ch]:
                stack.pop()
    if stack:
        return True, f"括号未完全闭合（剩余未闭合括号: {''.join(stack)}），疑似截断"

    # 指标 3: 尝试通过 ast.parse 进行 Python 语法完整性验证
    try:
        ast.parse(stripped)
    except SyntaxError as e:
        msg = str(e.msg).lower()
        if "unexpected eof" in msg or "eof while scanning" in msg or "unterminated" in msg:
            return True, f"Python 语法在末尾被切断: {e.msg}"

    return False, ""
