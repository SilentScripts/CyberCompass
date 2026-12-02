import pytest

from gap import RatingError, compute_gap, parse_ratings

# A tiny made-up specialization so the expected numbers are easy to check by hand.
SPEC = {
    "id": "demo",
    "name": "Demo",
    "skills": [
        {"id": "a", "name": "Skill A", "weight": 1},
        {"id": "b", "name": "Skill B", "weight": 5},
        {"id": "c", "name": "Skill C", "weight": 3},
    ],
    "resources": [
        {"id": "r1", "title": "Only A", "type": "x", "url": "https://e.com/1", "closesSkills": ["a"]},
        {"id": "r2", "title": "Only B", "type": "x", "url": "https://e.com/2", "closesSkills": ["b"]},
        {"id": "r3", "title": "B and C", "type": "x", "url": "https://e.com/3", "closesSkills": ["b", "c"]},
        {"id": "r4", "title": "Only C", "type": "x", "url": "https://e.com/4", "closesSkills": ["c"]},
    ],
}


def test_all_proficient_means_nothing_missing():
    result = compute_gap(SPEC, {"a": 3, "b": 3, "c": 3})
    assert result["missing"] == []
    assert [s["id"] for s in result["solid"]] == ["a", "b", "c"]
    assert result["resources"] == []  # no gaps, so nothing to recommend


def test_all_zero_orders_missing_by_weight():
    result = compute_gap(SPEC, {"a": 0, "b": 0, "c": 0})
    assert [m["skill"]["id"] for m in result["missing"]] == ["b", "c", "a"]
    # gap = weight * (3 - 0)
    assert [m["gap"] for m in result["missing"]] == [15, 9, 3]


def test_gap_formula_with_partial_rating():
    result = compute_gap(SPEC, {"a": 0, "b": 1, "c": 3})
    gaps = {m["skill"]["id"]: m["gap"] for m in result["missing"]}
    assert gaps == {"a": 3, "b": 10}  # c is proficient, so not missing
    assert [s["id"] for s in result["solid"]] == ["c"]


def test_top_three_resources_ranked_by_gaps_they_close():
    result = compute_gap(SPEC, {"a": 0, "b": 0, "c": 0})
    # scores: r3 = 15 + 9 = 24, r2 = 15, r4 = 9, r1 = 3
    assert [r["resource"]["id"] for r in result["resources"]] == ["r3", "r2", "r4"]
    assert [r["score"] for r in result["resources"]] == [24, 15, 9]


@pytest.mark.parametrize("bad", [4, -1, "2", None, 1.5, True])
def test_bad_rating_raises(bad):
    with pytest.raises(RatingError):
        compute_gap(SPEC, {"a": bad, "b": 0, "c": 0})


def test_missing_skill_raises():
    with pytest.raises(RatingError):
        compute_gap(SPEC, {"a": 0, "b": 0})


def test_unknown_skill_raises():
    with pytest.raises(RatingError):
        compute_gap(SPEC, {"a": 0, "b": 0, "c": 0, "zzz": 1})


def test_parse_ratings_converts_form_strings():
    form = {"rating_a": "0", "rating_b": "1", "rating_c": "2"}
    assert parse_ratings(SPEC, form) == {"a": 0, "b": 1, "c": 2}


@pytest.mark.parametrize("bad", ["", "abc", "4", "-1", "1.0", " "])
def test_parse_ratings_rejects_bad_text(bad):
    form = {"rating_a": bad, "rating_b": "1", "rating_c": "2"}
    with pytest.raises(RatingError):
        parse_ratings(SPEC, form)


def test_real_taxonomy_files_are_consistent():
    """Every resource must point at skills that exist, and weights must be 1-5."""
    from app import SPECS

    assert "pentest" in SPECS
    for spec in SPECS.values():
        skill_ids = {s["id"] for s in spec["skills"]}
        assert len(skill_ids) == len(spec["skills"]), "duplicate skill id"
        for skill in spec["skills"]:
            assert 1 <= skill["weight"] <= 5
        for resource in spec["resources"]:
            assert resource["url"].startswith(("https://", "http://"))
            for skill_id in resource["closesSkills"]:
                assert skill_id in skill_ids, f"{resource['id']} -> unknown skill {skill_id}"
