"""回填 V1 旧证据行到 V1.1 证据契约（补哈希/等级/observation）。

用法：cd backend && DATABASE_URL=... python ../scripts/backfill_evidence.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))

from app.core.database import SessionLocal
from app.evidence.backfill import backfill_evidence


def main() -> int:
    db = SessionLocal()
    try:
        n = backfill_evidence(db)
        print(f"backfilled {n} evidence rows")
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"backfill failed: {exc}", file=sys.stderr)
        return 1
    finally:
        db.close()


if __name__ == "__main__":
    raise SystemExit(main())
