import json
from pathlib import Path

import pytest
import shellproof

CASES = json.loads((Path(__file__).parents[3] / "tests" / "cases.json").read_text())


@pytest.mark.parametrize("case", CASES, ids=[c["command"][:40] for c in CASES])
def test_shared_cases(case):
    r = shellproof.check(case["command"])
    assert r.verdict == case["verdict"], r
    if "kinds" in case:
        assert sorted({e.kind for e in r.effects}) == case["kinds"]


def test_details():
    r = shellproof.check('rm -rf build "$DIR"')
    assert r.commands == (("rm", "-rf", "build", shellproof.Unknown('"$DIR"', False)),)
    assert r.effects[0].targets == ("build", shellproof.Unknown('"$DIR"', False))
    assert not r.read_only


def test_surrogates_raise():
    with pytest.raises(UnicodeEncodeError):
        shellproof.check("ls \udcff")
