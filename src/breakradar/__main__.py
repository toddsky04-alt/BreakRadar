"""Allow running BreakRadar via `python -m breakradar`."""

from breakradar.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
