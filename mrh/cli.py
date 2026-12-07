import argparse
import sys
from . import __version__
from . import scenarios

DESCRIPTION = (
    "CROA reference harness: a demonstrator of the CROA specification, "
    "not proof of CROA conformance."
)

VERSION_LINE = (
    "croa-reference-harness %s (demonstrator; demonstrates CROA spec v1.0.1; "
    "not a conformance result)" % __version__
)

DEMO_CHOICES = ["permit", "replay-blocked", "trajectory"]

class _VersionAction(argparse.Action):
    # argparse's built-in "version" action re-wraps the text to the terminal
    # width; the version line must be printed exactly, on one line.
    def __init__(self, option_strings, dest, **kwargs):
        super().__init__(option_strings, dest, nargs=0,
                         help="show program's version number and exit")

    def __call__(self, parser, namespace, values, option_string=None):
        print(VERSION_LINE)
        parser.exit()

def print_result(result):
    name, ok, detail = result
    print("[%s] %s\n        %s" % ("PASS" if ok else "FAIL", name, detail))
    return ok

def run_demo(demo_type):
    if demo_type == "permit":
        print("CROA demo: permit")
        return print_result(scenarios.positive_path())
    elif demo_type == "replay-blocked":
        print("CROA demo: replay-blocked (NT-003)")
        return print_result(scenarios.nt003_replay_blocked())
    elif demo_type == "trajectory":
        print("CROA demo: trajectory (NT-006) — trajectory hard limit")
        return print_result(scenarios.nt006())

def run_scenarios():
    print("CROA Reference Harness — demonstrator scenarios\n" + "-" * 66)
    behaved = 0
    for fn in scenarios.ALL:
        behaved += bool(print_result(fn()))
    print("-" * 66)
    print("%d/%d demonstrator scenarios behaved as expected (not a conformance result)"
          % (behaved, len(scenarios.ALL)))
    return behaved == len(scenarios.ALL)

def main(argv=None):
    parser = argparse.ArgumentParser(prog="croa", description=DESCRIPTION)
    parser.add_argument("--version", action=_VersionAction)

    subparsers = parser.add_subparsers(dest="command")

    demo_parser = subparsers.add_parser(
        "demo", help="run one demonstrator scenario", description=DESCRIPTION)
    demo_parser.add_argument("type", nargs="?", choices=DEMO_CHOICES, default="permit")

    subparsers.add_parser(
        "scenarios", help="run all demonstrator scenarios", description=DESCRIPTION)

    try:
        args = parser.parse_args(argv)
    except SystemExit as e:
        return e.code

    if args.command == "demo":
        ok = run_demo(args.type)
        return 0 if ok else 1
    elif args.command == "scenarios":
        ok = run_scenarios()
        return 0 if ok else 1
    else:
        parser.print_help()
        return 2

if __name__ == "__main__":
    sys.exit(main())
