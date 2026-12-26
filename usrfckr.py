#!/usr/bin/env python3
"""
usrfckr - Username list generator for security audits and user enumeration.

Reads names, usernames or emails from an input file and generates candidate
username lists using common enterprise naming conventions, for use with
tools such as kerbrute, ffuf, hydra, smtp-user-enum, etc.
"""

import argparse
import re
import sys
import unicodedata
from pathlib import Path

BANNER = """
\u2566 \u2566\u2566\u2550\u2557\u2566  \u2554\u2550\u2557\u2554\u2550\u2557\u2566\u2554\u2550\u2566\u2550\u2557
\u2551 \u2551\u2560\u2566\u255d\u2551  \u2560\u2563 \u2551  \u2560\u2569\u2557\u2560\u2566\u255d
\u255a\u2550\u255d\u2569\u255a\u2550\u2569\u2550\u255d\u255a  \u255a\u2550\u255d\u2569 \u2569\u2569\u255a\u2550
"""

GREEN = "\033[92m"
RED = "\033[91m"
RESET = "\033[0m"
BANNER_SPLIT = 9  # column where "USR" ends and "FCKR" begins

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
USERNAME_LIKE_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$")


def print_banner():
    if not sys.stdout.isatty():
        return
    for line in BANNER.splitlines():
        print(f"{GREEN}{line[:BANNER_SPLIT]}{RESET}{RED}{line[BANNER_SPLIT:]}{RESET}")


def detect_line_format(line: str) -> str:
    """Return one of: 'email', 'fullname', 'username'."""
    if EMAIL_RE.match(line):
        return "email"

    parts = line.split()
    if len(parts) >= 2:
        return "fullname"

    if len(parts) == 1 and USERNAME_LIKE_RE.match(parts[0]) and "." not in parts[0] \
            and "_" not in parts[0] and "-" not in parts[0]:
        return "username"

    if len(parts) == 1:
        return "username"

    return "unknown"


def strip_accents(text: str) -> str:
    normalized = unicodedata.normalize("NFKD", text)
    return "".join(ch for ch in normalized if not unicodedata.combining(ch))


def clean_token(token: str) -> str:
    token = strip_accents(token).lower()
    token = re.sub(r"[^a-z0-9]", "", token)
    return token


class Person:
    __slots__ = ("first", "last", "raw")

    def __init__(self, first: str, last: str, raw: str):
        self.first = first
        self.last = last
        self.raw = raw


def parse_fullname_line(line: str) -> Person | None:
    """
    Supports "First Last" and "First Middle Last". The first token is taken
    as first name and the last token as last name; middle tokens are ignored.
    """
    parts = line.split()
    if len(parts) < 2:
        return None
    first = clean_token(parts[0])
    last = clean_token(parts[-1])
    if not first or not last:
        return None
    return Person(first, last, line)


def parse_email_line(line: str) -> Person | None:
    local = line.split("@", 1)[0]
    sep_match = re.match(r"^([a-zA-Z]+)[._-]([a-zA-Z]+)$", local)
    if sep_match:
        first = clean_token(sep_match.group(1))
        last = clean_token(sep_match.group(2))
        if first and last:
            return Person(first, last, line)
    return None


# Patterns confirmed against real-world tools and corporate conventions:
# username-anarchy, statistically-likely-usernames, and common AD/email
# format guides (first.last, flast and firstlast being the three most
# frequent formats across most domains).
PATTERNS = {
    "first.last":  lambda f, l: f"{f}.{l}",
    "f.last":      lambda f, l: f"{f[0]}.{l}",
    "flast":       lambda f, l: f"{f[0]}{l}",
    "firstlast":   lambda f, l: f"{f}{l}",
    "last.first":  lambda f, l: f"{l}.{f}",
    "lastf":       lambda f, l: f"{l}{f[0]}",
    "lastfirst":   lambda f, l: f"{l}{f}",
    "first_last":  lambda f, l: f"{f}_{l}",
    "first-last":  lambda f, l: f"{f}-{l}",
    "first":       lambda f, l: f"{f}",
    "last":        lambda f, l: f"{l}",
    "firstl":      lambda f, l: f"{f}{l[0]}",
}

DEFAULT_PATTERN_ORDER = list(PATTERNS.keys())

CASE_MODES = ("lower", "upper", "capitalized")
DEFAULT_CASE_MODES = list(CASE_MODES)


def apply_case(username: str, mode: str) -> str:
    if mode == "lower":
        return username.lower()
    if mode == "upper":
        return username.upper()
    if mode == "capitalized":
        return username[:1].upper() + username[1:].lower() if username else username
    raise ValueError(f"unknown case mode: {mode}")


def expand_case_variants(username: str, modes):
    variants = [apply_case(username, mode) for mode in modes]
    seen = set()
    deduped = []
    for v in variants:
        if v not in seen:
            seen.add(v)
            deduped.append(v)
    return deduped


def generate_usernames(person: Person, patterns, case_modes, domain=None, collisions=None):
    results = []
    for name in patterns:
        fn = PATTERNS.get(name)
        if not fn or not person.first or not person.last:
            continue
        base = fn(person.first, person.last)
        if not base:
            continue
        for variant in expand_case_variants(base, case_modes):
            results.append(variant)
            if domain:
                results.append(f"{variant}@{domain}")
            if collisions:
                for suffix in collisions:
                    results.append(f"{variant}{suffix}")
                    if domain:
                        results.append(f"{variant}{suffix}@{domain}")
    return results


def parse_case_modes(spec: str):
    modes = [m.strip() for m in spec.split(",") if m.strip()]
    unknown = [m for m in modes if m not in CASE_MODES]
    if unknown:
        raise ValueError(
            f"unknown case mode(s): {', '.join(unknown)} "
            f"(available: {', '.join(CASE_MODES)})"
        )
    return modes


def parse_collision_suffixes(spec: str):
    """
    "1,01" -> ["1", "01"]
    "1-3"  -> ["1", "2", "3"]
    "01-03" -> ["01", "02", "03"] (zero-padding preserved)
    """
    suffixes = []
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            start_s, end_s = chunk.split("-", 1)
            width = len(start_s) if start_s.startswith("0") else 0
            start, end = int(start_s), int(end_s)
            for n in range(start, end + 1):
                suffixes.append(str(n).zfill(width) if width else str(n))
        else:
            suffixes.append(chunk)
    return suffixes


def build_arg_parser():
    parser = argparse.ArgumentParser(
        prog="usrfckr",
        description="Generate username lists for enumeration from names, "
                     "usernames or emails.",
    )
    parser.add_argument(
        "-i", "--input-file", type=Path,
        help="Input file, one entry per line (full name, username or email). "
             "Format per line is auto-detected unless --format is set. "
             "Required unless --list-rules is used.",
    )
    parser.add_argument(
        "-o", "--output-file", type=Path, default=None,
        help="Output file (plain text, one username per line). "
             "Defaults to stdout.",
    )
    parser.add_argument(
        "-f", "--format", choices=["auto", "fullname", "username", "email"],
        default="auto",
        help="Force the input line format instead of auto-detecting "
             "(default: auto).",
    )
    parser.add_argument(
        "-r", "--rules", default="all",
        help="Comma-separated list of pattern names to apply, or 'all' "
             f"(default). Available: {','.join(DEFAULT_PATTERN_ORDER)}.",
    )
    parser.add_argument(
        "-l", "--list-rules", action="store_true",
        help="List available pattern names with an example and exit.",
    )
    parser.add_argument(
        "-d", "--domain",
        help="Append @DOMAIN variants for every generated username "
             "(e.g. -d example.com).",
    )
    parser.add_argument(
        "-c", "--collisions",
        help="Add numeric collision suffixes, e.g. '1,01' or '1-3'. "
             "Produces variants like jdoe1, jdoe01.",
    )
    parser.add_argument(
        "-u", "--case", default="lower,upper,capitalized",
        help="Comma-separated case variants to generate per username: "
             f"{', '.join(CASE_MODES)}. Default generates all three "
             "(e.g. jdoe, JDOE, Jdoe).",
    )
    return parser


def list_rules():
    examples = {
        "first.last": "john.doe",
        "f.last": "j.doe",
        "flast": "jdoe",
        "firstlast": "johndoe",
        "last.first": "doe.john",
        "lastf": "doej",
        "lastfirst": "doejohn",
        "first_last": "john_doe",
        "first-last": "john-doe",
        "first": "john",
        "last": "doe",
        "firstl": "johnd",
    }
    print("Available rules:\n")
    for name in DEFAULT_PATTERN_ORDER:
        print(f"  {name:<12} {examples[name]}")


def main():
    print_banner()

    parser = build_arg_parser()
    args = parser.parse_args()

    if args.list_rules:
        list_rules()
        return 0

    if not args.input_file:
        parser.error("the following arguments are required: -i/--input-file")

    if not args.input_file.exists():
        print(f"error: input file not found: {args.input_file}", file=sys.stderr)
        return 1

    if args.rules == "all":
        selected_patterns = DEFAULT_PATTERN_ORDER
    else:
        selected_patterns = [r.strip() for r in args.rules.split(",") if r.strip()]
        unknown = [r for r in selected_patterns if r not in PATTERNS]
        if unknown:
            print(f"error: unknown rule(s): {', '.join(unknown)}", file=sys.stderr)
            print("use --list-rules to see available rules", file=sys.stderr)
            return 1

    collisions = parse_collision_suffixes(args.collisions) if args.collisions else None

    try:
        case_modes = parse_case_modes(args.case)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    lines = args.input_file.read_text(encoding="utf-8", errors="ignore").splitlines()

    all_usernames = []
    skipped = 0

    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        line_format = args.format if args.format != "auto" else detect_line_format(line)

        person = None
        if line_format == "fullname":
            person = parse_fullname_line(line)
        elif line_format == "email":
            person = parse_email_line(line)
        elif line_format == "username":
            cleaned = clean_token(line)
            if cleaned:
                for variant in expand_case_variants(cleaned, case_modes):
                    all_usernames.append(variant)
                    if args.domain:
                        all_usernames.append(f"{variant}@{args.domain}")
            continue

        if person is None:
            skipped += 1
            continue

        all_usernames.extend(
            generate_usernames(person, selected_patterns, case_modes, args.domain, collisions)
        )

    seen = set()
    deduped = []
    for u in all_usernames:
        if u not in seen:
            seen.add(u)
            deduped.append(u)
    all_usernames = deduped

    output_text = "\n".join(all_usernames)
    if args.output_file:
        args.output_file.write_text(output_text + ("\n" if output_text else ""), encoding="utf-8")
        print(f"{len(all_usernames)} usernames written to {args.output_file}", file=sys.stderr)
    else:
        if output_text:
            print(output_text)

    if skipped:
        print(f"warning: {skipped} line(s) skipped (unparseable)", file=sys.stderr)

    return 0


if __name__ == "__main__":
    sys.exit(main())
