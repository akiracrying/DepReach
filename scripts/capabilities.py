"""Show supported inputs and evidence without scanning a project."""
import argparse
import json
import sys
import textwrap
from pathlib import Path

from scripts.capability_data import CAPABILITIES


_SCOPE = ("Development CLI capabilities. A dependency path does not establish a function call. "
          "Static calls alone cannot establish runtime behavior or exploitability.")
_DOCS = "https://github.com/akiracrying/DepReach/blob/main/"


def _text(rows):
    lines = ["DepReach capabilities", _SCOPE, ""]
    if len(rows) == 1:
        row, = rows
        lines.append(row["ecosystem"])
        for name, value in (
            ("Inputs", ", ".join(row["inputs"])), ("Paths", row["paths"]),
            ("Call review", row["calls"] or "Unavailable for this input"),
            ("Review options", " ".join(row["review_flags"])),
            ("Python extra", f"depreach[{row['extra']}]" if row["extra"] else None),
            ("Repair", row["repair"] or "No supported automatic repair"),
            ("Runtime", row["runtime"]), ("Limits", row["limits"]), ("Guide", _DOCS + row["guide"]),
        ):
            if value:
                lines += [name, textwrap.fill(value, width=92, initial_indent="  ", subsequent_indent="  ",
                                             break_long_words=False, break_on_hyphens=False)]
    else:
        width = max(len(row["id"]) for row in rows)
        lines.append(f"{'ID':<{width}}  Calls   Repair  Ecosystem and inputs")
        for row in rows:
            calls = "review" if row["calls"] else "-"
            fix = "option" if row["repair"] else "-"
            lines.append(f"{row['id']:<{width}}  {calls:<6}  {fix:<6}  {row['ecosystem']}  "
                         + ", ".join(row["inputs"]))
        lines += ["", "Run depreach capabilities ID for conditions and limits.",
                  "Repair support varies from preview to a tested change. See each entry for details."]
    return "\n".join(lines)


def _cell(value):
    return value.replace("|", r"\|").replace("\n", " ")


def markdown(rows, *, local=False):
    lines = ["# DepReach capabilities", "", _SCOPE, "",
             "Use `depreach capabilities ID` for one entry. Use `--calls` for reviewed call adapters.",
             "Repair support varies by input. A proposed change still needs verification.", ""]
    if local:
        lines += ["See [adapter checks](ADAPTER_CHECKS.md) for reproducible controls and their limitations.", ""]
    lines += ["| ID | Input | Dependency paths | Call review | Repair |", "| --- | --- | --- | --- | --- |"]
    for row in rows:
        names = ", ".join(f"`{name}`" for name in row["inputs"])
        guide = row["guide"].removeprefix("docs/") if local else _DOCS + row["guide"]
        label = f'[{row["ecosystem"]}]({guide}) · {names}'
        cells = (row["id"], label, row["paths"], row["calls"] or "Unavailable", row["repair"] or "Unavailable")
        lines.append("| " + " | ".join(_cell(cell) for cell in cells) + " |")
    lines += ["", "## Requirements and limits", ""]
    for row in rows:
        lines += [f'### {row["id"]}', "", row["runtime"], "", row["limits"], ""]
        if row["extra"]:
            lines += [f'Python extra · `depreach[{row["extra"]}]`', ""]
        if row["review_flags"]:
            flags = " ".join(f"`{flag}`" for flag in row["review_flags"])
            lines += [f"Review options · {flags}", ""]
    return "\n".join(lines).rstrip()


def main(argv=None):
    parser = argparse.ArgumentParser(prog="depreach capabilities", description=__doc__, allow_abbrev=False)
    parser.add_argument("id", nargs="?", choices=[row["id"] for row in CAPABILITIES],
                        help="Show one adapter, including its limitations")
    parser.add_argument("--calls", action="store_true", help="Only show adapters supporting reviewed calls")
    parser.add_argument("--format", choices=("text", "json", "markdown", "html"), default="text")
    parser.add_argument("-o", "--output", type=Path, help="Create a new UTF-8 file instead of printing")
    args = parser.parse_args(argv)
    rows = [row for row in CAPABILITIES if (not args.calls or row["calls"]) and args.id in (None, row["id"])]
    if not rows:
        parser.error("This input has no reviewed call adapter. Omit --calls to inspect its inventory support.")
    if args.format == "json":
        content = json.dumps({"schema": 1, "scope": _SCOPE, "adapters": rows}, indent=2)
    elif args.format == "markdown":
        content = markdown(rows)
    elif args.format == "html":
        from scripts.capability_html import render
        content = render(rows)
    else:
        content = _text(rows)
    if args.output:
        try:
            with args.output.open("x", encoding="utf-8", newline="\n") as stream:
                stream.write(content + "\n")
        except OSError:
            parser.error("Choose a new file in an existing writable directory")
    elif not sys.stdout.isatty() and hasattr(sys.stdout, "buffer"):
        # Preserve the declared UTF-8 encoding when redirected on Windows.
        sys.stdout.buffer.write((content + "\n").encode("utf-8"))
    else:
        print(content)
    return 0
