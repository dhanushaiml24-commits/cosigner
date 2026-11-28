"""Command line interface for Cosigner."""

from __future__ import annotations

import argparse
from collections.abc import Sequence

from . import __version__
from .config import Settings, load_settings


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cosigner",
        description="Cosigner - unattended, fail-closed bill and renewal processing.",
    )
    parser.add_argument("--version", action="version", version=f"cosigner {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")
    sub.add_parser("mode", help="show the active extraction mode and runtime home")
    return parser


def dispatch(args: argparse.Namespace, settings: Settings) -> int:
    if args.command == "mode":
        print(f"mode={settings.mode}")
        print(f"home={settings.home}")
        return 0
    return 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    return dispatch(args, load_settings())
