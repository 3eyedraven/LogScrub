#!/usr/bin/env python3
"""Redact sensitive values from text files using only the Python standard library."""

import argparse
from pathlib import Path
import re
import sys
from typing import Dict, List, Pattern, Tuple


SUPPORTED_EXTENSIONS = {".txt", ".log", ".json", ".md", ".xml", ".yml", ".properties"}

RULES: List[Tuple[str, Pattern[str], str]] = [
    (
        "PRIVATE_KEY",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.IGNORECASE | re.MULTILINE,
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        "JWT_TOKEN",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "[REDACTED_JWT]",
    ),
    (
        "AUTH_HEADER",
        re.compile(
            r"""((?:authorization|x-auth-token|x-api-key)\s*[:=]\s*(?:bearer|basic)?\s*["']?)[A-Za-z0-9._~+/=-]{12,}(["']?)""",
            re.IGNORECASE | re.MULTILINE,
        ),
        r"\1[REDACTED_TOKEN]\2",
    ),
    (
        "API_KEY",
        re.compile(
            r"\b(?:AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{35}|gh[pousr]_[A-Za-z0-9_]{36,}|sk-[A-Za-z0-9_-]{20,})\b"
        ),
        "[REDACTED_API_KEY]",
    ),
    (
        "SECRET_KV",
        re.compile(
            r"""(["']?(?:password|passwd|pwd|secret|client_secret|access_token|refresh_token|api_key|apikey)["']?\s*[:=]\s*["']?)[^\s"',;}\]]+(["']?)""",
            re.IGNORECASE | re.MULTILINE,
        ),
        r"\1[REDACTED_SECRET]\2",
    ),
    (
        "CREDIT_CARD",
        re.compile(r"\b(?:\d[ -]?){13,19}\b"),
        "[REDACTED_CARD]",
    ),
    (
        "SSN",
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        "[REDACTED_SSN]",
    ),
    (
        "EMAIL",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
    (
        "IPV4",
        re.compile(
            r"\b(?!127\.0\.0\.1\b)(?!0\.0\.0\.0\b)(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
        ),
        "[REDACTED_IP]",
    ),
    (
        "PHONE",
        re.compile(r"(?<!\w)(?:\+?\d{1,3}[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?)\d{3}[-.\s]?\d{4}(?!\w)"),
        "[REDACTED_PHONE]",
    ),
]


def sanitized_path(source: Path) -> Path:
    return source.with_name(source.stem + "_sanitized" + source.suffix)


def collect_files(input_path: Path) -> List[Path]:
    if input_path.is_file():
        if input_path.suffix.lower() not in SUPPORTED_EXTENSIONS:
            raise ValueError("input file is not a supported text file")
        return [input_path]
    if input_path.is_dir():
        return sorted(
            path
            for path in input_path.rglob("*")
            if path.is_file() and path.suffix.lower() in SUPPORTED_EXTENSIONS
        )
    raise ValueError("input path does not exist or is not a file or directory")


def redact(
    text: str, keep_ips: bool
) -> Tuple[str, Dict[str, Tuple[int, List[int]]]]:
    findings: Dict[str, Tuple[int, List[int]]] = {}
    for name, pattern, _ in RULES:
        if name == "IPV4" and keep_ips:
            continue
        lines: List[int] = []
        matches = list(pattern.finditer(text))
        for match in matches:
            line_number = text.count("\n", 0, match.start()) + 1
            if line_number not in lines:
                lines.append(line_number)
        if matches:
            findings[name] = (len(matches), lines)

    sanitized = text
    for name, pattern, replacement in RULES:
        if name != "IPV4" or not keep_ips:
            sanitized = pattern.sub(replacement, sanitized)
    return sanitized, findings


def output_path_for(
    source: Path, input_root: Path, output: Path, batch: bool
) -> Path:
    if not batch:
        return output
    relative = source.relative_to(input_root)
    return output / relative.parent / (
        relative.stem + "_sanitized" + relative.suffix
    )


def print_report(
    source: Path,
    destination: Path,
    findings: Dict[str, Tuple[int, List[int]]],
    dry_run: bool,
) -> None:
    print("File: {}".format(source))
    if dry_run:
        print("Output: {} (dry run; not written)".format(destination))
    else:
        print("Output: {}".format(destination))
    print("{:<18} {:>5}  {}".format("CATEGORY", "COUNT", "LINES"))
    if not findings:
        print("{:<18} {:>5}  {}".format("No findings", 0, "-"))
    else:
        for name, _, _ in RULES:
            if name in findings:
                count, lines = findings[name]
                print(
                    "{:<18} {:>5}  {}".format(
                        name, count, ", ".join(str(line) for line in lines)
                    )
                )
    print()


def main(argv: List[str] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Redact PII, credentials, and tokens from supported text files."
    )
    parser.add_argument("input_path", type=Path, help="text file or directory to scan")
    output_group = parser.add_mutually_exclusive_group()
    output_group.add_argument(
        "-o", "--output", type=Path, help="output file or batch output directory"
    )
    output_group.add_argument(
        "--in-place", action="store_true", help="overwrite input file(s)"
    )
    parser.add_argument(
        "--dry-run", action="store_true", help="report findings without writing files"
    )
    parser.add_argument(
        "--keep-ips", action="store_true", help="preserve IPv4 addresses"
    )
    args = parser.parse_args(argv)

    try:
        input_path = args.input_path
        files = collect_files(input_path)
        batch = input_path.is_dir()
        if (
            args.output is not None
            and batch
            and args.output.exists()
            and not args.output.is_dir()
        ):
            raise ValueError("batch output path must be a directory")
        if (
            args.output is not None
            and not batch
            and args.output.exists()
            and args.output.is_dir()
        ):
            raise ValueError("single-file output path must be a file")

        had_error = False
        for source in files:
            if args.in_place:
                destination = source
            elif args.output is None:
                destination = sanitized_path(source)
            else:
                destination = output_path_for(source, input_path, args.output, batch)

            try:
                original = source.read_text(encoding="utf-8", errors="replace")
                sanitized, findings = redact(original, args.keep_ips)
                print_report(source, destination, findings, args.dry_run)
                if not args.dry_run:
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    destination.write_text(sanitized, encoding="utf-8")
            except OSError as error:
                print("Error processing {}: {}".format(source, error), file=sys.stderr)
                had_error = True
        return 1 if had_error else 0
    except (OSError, ValueError) as error:
        print("Error: {}".format(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
