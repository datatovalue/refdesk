"""`python -m evals <command> [args]` runs `evals.commands.<command>.main(args)`."""
from __future__ import annotations

import importlib
import pkgutil
import sys

from evals import commands


def _commands() -> dict[str, str]:
    """Command name -> first docstring line, for every module in `evals.commands`."""
    found: dict[str, str] = {}
    for info in sorted(pkgutil.iter_modules(commands.__path__), key=lambda i: i.name):
        if info.name.startswith("_"):
            continue
        doc = importlib.import_module(f"evals.commands.{info.name}").__doc__ or ""
        found[info.name] = doc.strip().splitlines()[0] if doc.strip() else ""
    return found


def _usage() -> str:
    lines = ["usage: python -m evals <command> [args]", "", "commands:"]
    lines += [f"  {name:<10} {summary}" for name, summary in _commands().items()]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if not args or args[0] in ("-h", "--help"):
        print(_usage())
        return 0
    name, rest = args[0], args[1:]
    if name.startswith("_") or name not in _commands():
        print(f"Unknown command {name!r}.\n\n{_usage()}", file=sys.stderr)
        return 2
    return importlib.import_module(f"evals.commands.{name}").main(rest)


if __name__ == "__main__":
    sys.exit(main())
