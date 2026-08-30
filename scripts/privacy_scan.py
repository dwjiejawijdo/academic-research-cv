#!/usr/bin/env python3
"""学术简历 Skill 仓库的保守型公开发布前隐私扫描器。"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path


TEXT_EXTENSIONS = {".md", ".txt", ".yaml", ".yml", ".json", ".py", ".toml", ".ini"}
BLOCKED_EXTENSIONS = {
    ".doc", ".docx", ".pdf", ".png", ".jpg", ".jpeg", ".webp", ".gif",
    ".ppt", ".pptx", ".xls", ".xlsx", ".zip", ".7z", ".rar",
}
ALLOWED_PUBLIC_ARTIFACTS = {
    "assets/chinese-cv-redacted.png",
    "assets/english-cv-redacted.png",
}
SKIP_DIRS = {".git", "__pycache__", ".venv", "venv"}
PATTERNS = {
    "邮箱": re.compile(r"(?i)\b[A-Z0-9._%+-]+@(?!example\.(?:com|org|net)\b)[A-Z0-9.-]+\.[A-Z]{2,}\b"),
    "中国大陆手机号": re.compile(r"(?<!\d)(?:\+?86[- ]?)?1[3-9]\d{9}(?!\d)"),
    "中国居民身份证号": re.compile(r"(?<!\d)\d{17}[\dXx](?!\d)"),
    "DOI": re.compile(r"(?i)\b10\.\d{4,9}/[-._;()/:A-Z0-9]+"),
    "ORCID": re.compile(r"\b\d{4}-\d{4}-\d{4}-\d{3}[\dX]\b"),
}


def iter_files(root: Path):
    for path in root.rglob("*"):
        if path.is_file() and not any(part in SKIP_DIRS for part in path.parts):
            yield path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", nargs="?", default=".", help="仓库根目录")
    parser.add_argument(
        "--deny",
        action="append",
        default=[],
        help="需要拦截的私人敏感词；可重复使用，不得把敏感词写入仓库",
    )
    args = parser.parse_args()
    root = Path(args.root).resolve()
    findings: list[str] = []

    for path in iter_files(root):
        rel = path.relative_to(root)
        suffix = path.suffix.lower()
        normalized = rel.as_posix()
        if suffix in BLOCKED_EXTENSIONS and normalized not in ALLOWED_PUBLIC_ARTIFACTS:
            findings.append(f"禁止上传的文件：{rel}")
            continue
        if normalized in ALLOWED_PUBLIC_ARTIFACTS:
            continue
        if suffix not in TEXT_EXTENSIONS and path.name not in {"LICENSE", ".gitignore"}:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            findings.append(f"非 UTF-8 文本文件：{rel}")
            continue
        for label, pattern in PATTERNS.items():
            for match in pattern.finditer(text):
                line = text.count("\n", 0, match.start()) + 1
                findings.append(f"{label}: {rel}:{line}")
        lowered = text.casefold()
        for term in args.deny:
            if term and term.casefold() in lowered:
                findings.append(f"命中私人敏感词：{rel}（{term!r}）")

    if findings:
        print("隐私扫描未通过：")
        for item in findings:
            print(f"- {item}")
        return 1
    print("隐私扫描通过：未发现禁止上传的文件或已配置的敏感标识。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
