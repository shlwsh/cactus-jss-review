"""Lite-50 v3.0 错误反馈生成器（工程验证与生产完全相同）."""

from __future__ import annotations

from typing import Optional


def generate_correction_feedback(
    error_type: str,
    error_detail: str,
    layer: int,
    original_output: str,
    suggestions: Optional[list[str]] = None,
    attempt: int = 1,
    max_attempts: int = 2,
) -> str:
    """生成详细的修正反馈 Prompt."""
    if not suggestions:
        suggestions = ["请检查代码完整性，补全未完成的语句或结构，切勿截断"]

    feedback_parts = [
        "",
        "=" * 60,
        "【重要】你的上一次输出存在错误，需要修正",
        f"错误类型：{error_type}",
        f"错误详情：{error_detail}",
        f"检测层级：Layer {layer}（1=正则 2=AST 3=括号 4=控制流）",
        f"当前尝试：第 {attempt}/{max_attempts} 次",
        "=" * 60,
        "",
        "【修正要求】",
        "1. replacement 必须是完整的 Python 语句（能被 `ast.parse()` 解析）",
        "2. 语句不能以运算符结尾（如 `+`, `-`, `*`, `/`, `,`）",
        "3. 括号、引号必须完全配对",
        "4. if/for/while/def/class 必须有完整的 body",
        "5. return/raise 必须有完整的表达式",
        "",
        "【你上一次输出的内容】",
        "```python",
        original_output[:2000] if len(original_output) > 2000 else original_output,
        "```",
        "",
        "【具体修复建议】",
    ]

    for i, suggestion in enumerate(suggestions, 1):
        feedback_parts.append(f"{i}. {suggestion}")

    feedback_parts.extend([
        "",
        "请基于以上错误信息，重新生成完整的 replacement。",
        "确保输出能被 Python 的 `ast.parse()` 解析为完整的语句。",
    ])

    return "\n".join(feedback_parts)
