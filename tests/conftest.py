import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

RULES = ROOT / "rules" / "lab.rules"
needs_suricata = pytest.mark.skipif(shutil.which("suricata") is None, reason="suricata not installed")
needs_tshark = pytest.mark.skipif(shutil.which("tshark") is None, reason="tshark not installed")


@pytest.fixture(scope="session")
def pcaps(tmp_path_factory):
    from ruleslab.traffic import write_pcaps

    return write_pcaps(tmp_path_factory.mktemp("pcaps"), seed=2027, evasion=True)
