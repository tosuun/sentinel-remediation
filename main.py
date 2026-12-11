"""CLI launcher delegating to src/sentinel/cli.py."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / 'src'))
from sentinel.cli import main  # noqa: E402

if __name__ == '__main__':
    main()
