"""Lab baseline reset launcher delegating to src/sentinel/reset_lab_baseline.py."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / 'src'))
from sentinel.reset_lab_baseline import main  # noqa: E402

if __name__ == '__main__':
    main()
