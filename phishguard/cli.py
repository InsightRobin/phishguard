"""Command-line interface.

Examples:
    python -m phishguard check "http://paypal.secure-login.xyz/verify"
    python -m phishguard batch urls.txt --json
    python -m phishguard train --data data/my_dataset.csv
    python -m phishguard serve --port 5000
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .model import DEFAULT_MODEL_PATH, predict, train

COLOURS = {"phishing": "\033[91m", "suspicious": "\033[93m", "safe": "\033[92m"}
RESET = "\033[0m"


def _colour(text: str, verdict: str, enabled: bool) -> str:
    return f"{COLOURS[verdict]}{text}{RESET}" if enabled else text


def _print_result(result: dict, colour: bool) -> None:
    label = result["verdict"].upper()
    print(f"\n  URL:     {result['url']}")
    print(f"  Verdict: {_colour(label, result['verdict'], colour)}  (risk score {result['risk_score']}/100)")
    if result["reasons"]:
        print("  Why:")
        for r in result["reasons"]:
            print(f"    - [{r['severity']}] {r['message']}")
    else:
        print("  Why:     no rule-based red flags found")


def cmd_check(args: argparse.Namespace) -> int:
    result = predict(args.url, args.model)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        _print_result(result, colour=sys.stdout.isatty())
    return 1 if result["verdict"] == "phishing" else 0


def cmd_batch(args: argparse.Namespace) -> int:
    lines = Path(args.file).read_text(encoding="utf-8").splitlines()
    urls = [l.strip() for l in lines if l.strip() and not l.startswith("#")]
    results = [predict(u, args.model) for u in urls]
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        print(f"{'VERDICT':<11} {'SCORE':>5}  URL")
        for r in results:
            print(f"{_colour(r['verdict'].upper().ljust(11), r['verdict'], sys.stdout.isatty())} {r['risk_score']:>5}  {r['url']}")
        flagged = sum(r["verdict"] != "safe" for r in results)
        print(f"\n{flagged}/{len(results)} URLs flagged as phishing or suspicious.")
    return 0


def cmd_train(args: argparse.Namespace) -> int:
    print("Training model...")
    metrics = train(args.data, args.model, args.url_col, args.label_col)
    print(metrics["report"])
    print(f"ROC-AUC: {metrics['roc_auc']}   Samples: {metrics['samples']}   Time: {metrics['training_seconds']}s")
    print("Top features:")
    for f in metrics["top_features"][:5]:
        print(f"  {f['feature']:<26} {f['importance']:.3f}")
    print(f"\nModel saved to {args.model}")
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    from .app import create_app

    create_app().run(host=args.host, port=args.port, debug=args.debug)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="phishguard", description="Detect phishing URLs with machine learning.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--model", default=str(DEFAULT_MODEL_PATH), help="path to the model file")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("check", help="analyse a single URL")
    p.add_argument("url")
    p.add_argument("--json", action="store_true", help="output JSON")
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("batch", help="analyse a file of URLs (one per line)")
    p.add_argument("file")
    p.add_argument("--json", action="store_true", help="output JSON")
    p.set_defaults(func=cmd_batch)

    p = sub.add_parser("train", help="train the model on a CSV dataset")
    p.add_argument("--data", default=None, help="CSV file (default: bundled demo data)")
    p.add_argument("--url-col", default="url")
    p.add_argument("--label-col", default="label")
    p.set_defaults(func=cmd_train)

    p = sub.add_parser("serve", help="start the web dashboard")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=5000)
    p.add_argument("--debug", action="store_true")
    p.set_defaults(func=cmd_serve)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (ValueError, FileNotFoundError, KeyError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
