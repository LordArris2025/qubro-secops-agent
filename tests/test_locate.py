from app.core.locate import locate_values, match_words

WORDS = {"text": ["ALERT", "10.20.1.15", "->", "svc-maint,", "48"],
         "left": [0, 100, 210, 300, 400], "top": [50] * 5, "width": [80, 100, 20, 90, 20], "height": [10] * 5}


def test_exact_word_is_located_and_normalised():
    assert match_words(WORDS, 1000, 100, "10.20.1.15") == [[0.1, 0.5, 0.1, 0.1]]
    assert match_words(WORDS, 1000, 100, "SVC-MAINT") == [[0.3, 0.5, 0.09, 0.1]]


def test_partial_short_or_absent_values_are_not_located():
    assert match_words(WORDS, 1000, 100, "10.20.1.1") == []
    assert match_words(WORDS, 1000, 100, "48") == []
    assert match_words(WORDS, 1000, 100, "4444") == []


def test_no_image_gives_empty_lists():
    assert locate_values(None, ["a", "b"]) == [[], []]
