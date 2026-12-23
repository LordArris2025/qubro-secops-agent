from app.pipeline import _cve_note
from app.schemas import Claim


def claim(verdict: str) -> Claim:
    return Claim(id="c1", text="CVE-2099-1001 is fixed", kind="cve", needle="CVE-2099-1001", citation={}, verdict=verdict)


def test_unverified_cve_is_marked():
    assert "UNVERIFIED" in _cve_note("CVE-2099-1001", [claim("unverified")])
    assert "UNVERIFIED" in _cve_note("CVE-2099-1001", [])


def test_verified_cve_and_other_indicators_are_not_marked():
    assert _cve_note("CVE-2099-1001", [claim("verified")]) == ""
    assert _cve_note("10.20.1.15", []) == ""


def test_blast_radius_ignores_the_models_own_list():
    from app.core import graph
    from app.schemas import Topology

    t = Topology(nodes=["a", "b", "c", "d"], edges=[("a", "b"), ("b", "c"), ("c", "d")], compromised=["a"])
    assert graph.blast_radius(graph.build_graph(t), t.compromised, 2) == ["a", "b", "c"]
