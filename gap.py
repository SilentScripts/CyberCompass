"""Gap logic: compare a learner's self-ratings to what a specialization needs.

What this file does:
  - parse_ratings: turns the submitted form into numbers, e.g. {"linux": 2}.
  - check_ratings: makes sure every skill has one valid rating (0-3).
  - compute_gap:   works out what's solid, what's missing, and the top 3 resources.

This file has no Flask in it on purpose. It is plain Python that takes data in
and returns data out, so it can be unit-tested without starting a web server.
"""

# The rating scale: 0 = Unfamiliar, 1 = Familiar, 2 = Confident, 3 = Proficient
VALID_RATINGS = (0, 1, 2, 3)
MAX_RATING = 3
TOP_N_RESOURCES = 3  # how many resources to recommend


class RatingError(ValueError):
    """Raised when ratings are missing or not one of 0, 1, 2, 3."""


def check_ratings(spec, ratings):
    """Make sure there is exactly one valid rating for every skill in spec.

    Raises RatingError with a message that is safe to show to the user.
    """
    if not isinstance(ratings, dict):
        raise RatingError("Ratings must be a dictionary.")

    # Every skill needs a rating, and it must be a whole number from the scale.
    for skill in spec["skills"]:
        value = ratings.get(skill["id"])
        if value is None:
            raise RatingError(f'Please rate "{skill["name"]}".')
        # bool is a subclass of int in Python (True == 1), so reject it explicitly.
        if isinstance(value, bool) or not isinstance(value, int) or value not in VALID_RATINGS:
            raise RatingError(f'Invalid rating for "{skill["name"]}".')

    # No ratings for skills this specialization doesn't have.
    known_ids = {skill["id"] for skill in spec["skills"]}
    for skill_id in ratings:
        if skill_id not in known_ids:
            raise RatingError("Ratings contain an unknown skill.")


def parse_ratings(spec, form):
    """Turn form fields like rating_linux = "2" into {"linux": 2}.

    `form` is anything with a .get() method (Flask's request.form or a dict).
    Text from a browser is always a string, so we convert carefully: "2" is fine,
    "abc", "4", "-1", "" and missing fields all raise RatingError.
    """
    ratings = {}

    for skill in spec["skills"]:
        raw = form.get(f"rating_{skill['id']}")
        if raw is None or raw == "":
            raise RatingError(f'Please rate "{skill["name"]}".')

        try:
            value = int(raw)
        except (TypeError, ValueError):
            raise RatingError(f'Invalid rating for "{skill["name"]}".')

        ratings[skill["id"]] = value

    check_ratings(spec, ratings)  # range check (0-3) and no extra skills
    return ratings


def compute_gap(spec, ratings):
    """Return what is solid, what is missing (biggest gap first), and the top resources.

    gap = weight * (3 - rating)
      - weight (1-5): how much this specialization cares about the skill
      - (3 - rating): how far the learner is from "proficient"
    A proficient learner (rating 3) has gap 0. A heavy skill never touched has the biggest gap.
    """
    check_ratings(spec, ratings)

    # 1. Work out the gap for each skill and sort skills into solid / missing.
    solid = []
    missing = []
    gaps = {}  # skill id -> gap, used to score resources below

    for skill in spec["skills"]:
        rating = ratings[skill["id"]]
        gap = skill["weight"] * (MAX_RATING - rating)
        gaps[skill["id"]] = gap

        if gap == 0:
            solid.append(skill)
        else:
            missing.append({"skill": skill, "rating": rating, "gap": gap})

    # 2. Biggest gap first. sorted() is stable: equal gaps keep their JSON-file order.
    missing = sorted(missing, key = lambda item: item["gap"], reverse = True)

    # 3. Score each resource: it's worth as much as the gaps it helps close.
    scored = []
    for resource in spec["resources"]:
        score = sum(gaps.get(skill_id, 0) for skill_id in resource["closesSkills"])
        if score > 0:
            scored.append({"resource": resource, "score": score})
    scored = sorted(scored, key = lambda item: item["score"], reverse = True)

    # 4. Return everything results.html needs, keeping only the top resources.
    return {
        "solid": solid,
        "missing": missing,
        "resources": scored[:TOP_N_RESOURCES],
    }
