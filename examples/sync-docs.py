#!/usr/bin/env python3
"""Keeps the code blocks of the documentation equal to the example files.

A block is included by the comment above its fence:

    <!-- include: examples/python/host.py -->

`sync-docs.py` rewrites every such block, `sync-docs.py --check` fails on a difference.
"""

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PAGES = ("README.md", "bindings/**/README.md", "crates/*/README.md", "docs/**/*.md")
BLOCK = re.compile(
    r"(?P<head><!-- include: (?P<path>\S+) -->\n+```(?P<lang>\w*)\n)(?P<body>.*?)(?P<tail>^```$)",
    re.DOTALL | re.MULTILINE,
)


def main():
    check = sys.argv[1:] == ["--check"]
    drifted = []
    included = 0
    pages = sorted({page for pattern in PAGES for page in ROOT.glob(pattern)})
    for page in pages:
        if "node_modules" in page.parts or "target" in page.parts:
            continue
        text = page.read_text(encoding="utf-8")

        def current(match):
            nonlocal included
            included += 1
            source = (ROOT / match["path"]).read_text(encoding="utf-8")
            if source != match["body"]:
                drifted.append(f"{page.relative_to(ROOT)}: {match['path']}")
            return match["head"] + source + match["tail"]

        updated = BLOCK.sub(current, text)
        if not check and updated != text:
            page.write_text(updated, encoding="utf-8")
    if not included:
        raise SystemExit("sync-docs: no included block found")
    if check and drifted:
        raise SystemExit(
            "sync-docs: these blocks differ from their files, run "
            "`python3 examples/sync-docs.py`:\n  " + "\n  ".join(drifted)
        )
    print(f"sync-docs: {included} blocks, {len(drifted)} {'differ' if check else 'updated'}")


if __name__ == "__main__":
    main()
