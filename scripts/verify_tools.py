"""Build-time self-check: the worker image must actually run every scanner.

Run inside the worker image as ``PYTHONPATH=/app python scripts/verify_tools.py``.
It uses the same adapter code the worker uses at runtime, so a binary that
merely exists (for example the Python ``httpx`` console script) or exits
non-zero fails the build instead of silently degrading every scan.
"""
import sys

from app.scanners.tools import all_adapters, load_tools

# ZAP is a sidecar service and gvm-cli refuses to run as root; both are
# validated at runtime through their own configuration pages.
SKIP = {"zap", "greenbone"}


def main() -> int:
    load_tools()
    failed: list[str] = []
    for cls in all_adapters():
        adapter = cls()
        if adapter.name in SKIP:
            continue
        installed, version = adapter.detect_version()
        print(f"{adapter.name:12s} installed={installed} version={version[:60]}")
        if not installed:
            failed.append(adapter.name)
        elif adapter.environment_warnings():
            for warning in adapter.environment_warnings():
                print(f"{adapter.name:12s} WARNING {warning}")
    if failed:
        print(f"tool self-check failed: {failed}", file=sys.stderr)
        return 1
    print("all packaged tools verified")
    return 0


if __name__ == "__main__":
    sys.exit(main())
