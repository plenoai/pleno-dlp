"""Regression guard: server must load NER models via spaCy package-name lookup.

Production playground broke after PR #34 because `_init_presidio` resolved models
through a filesystem path (`packages/models/...`) that no longer existed once the
Dockerfile switched from `COPY packages/models/` to HF wheel install (PR #23,
4 weeks earlier). The bug stayed latent until cache eviction.
"""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from unittest.mock import call, patch

import pytest
import spacy


@pytest.fixture
def uninitialized_app(monkeypatch):
    import src.app as app

    for name in ("_nlp_ja", "_nlp_en", "_analyzer", "_anonymizer"):
        monkeypatch.setattr(app, name, None)
    app._cached_analyze.cache_clear()
    yield app
    app._cached_analyze.cache_clear()


def test_init_presidio_uses_shared_policy_and_allows_missing_en(uninitialized_app):
    app = uninitialized_app
    japanese = spacy.blank("ja")
    with (
        patch("spacy.util.get_package_version", return_value="0.2.0"),
        patch("spacy.load", side_effect=[japanese, OSError("missing en")]) as load,
    ):
        app._init_presidio()

    assert load.call_args_list == [
        call("pleno_anonymize_ja", exclude=["vocab"]),
        call("pleno_anonymize_en"),
    ]
    assert app._nlp_ja is japanese
    assert app._nlp_en is None


def test_init_presidio_requires_ja(uninitialized_app):
    with (
        patch("spacy.util.get_package_version", return_value=None),
        patch("spacy.load", side_effect=OSError("missing ja")) as load,
        pytest.raises(OSError, match="missing ja"),
    ):
        uninitialized_app._init_presidio()

    load.assert_called_once_with("pleno_anonymize_ja")
    assert uninitialized_app._analyzer is None


def test_parallel_cache_misses_match_serial_analysis(uninitialized_app, monkeypatch):
    app = uninitialized_app
    japanese = spacy.blank("ja")
    with patch("spacy.load", side_effect=[japanese, OSError("missing en")]):
        app._init_presidio()

    def analyze(text):
        return app._cached_analyze(text, "ja", ("PHONE_NUMBER",))

    texts = [
        "本日の連絡先。" * 100 + f"電話：090-1234-{index:04d}" for index in range(8)
    ]
    expected = [analyze(text) for text in texts]
    assert all(expected)
    app._cached_analyze.cache_clear()
    make_doc = japanese.make_doc
    concurrent = Barrier(4, timeout=5)

    def concurrent_make_doc(text):
        concurrent.wait()
        doc = make_doc(text)
        concurrent.wait()
        return doc

    monkeypatch.setattr(japanese, "make_doc", concurrent_make_doc)
    with ThreadPoolExecutor(max_workers=4) as pool:
        assert list(pool.map(analyze, texts)) == expected


def test_init_presidio_loads_real_ja_model(uninitialized_app):
    """`_init_presidio()` must succeed when pleno_anonymize_ja wheel is installed."""
    pytest.importorskip("pleno_anonymize_ja")

    app = uninitialized_app
    app._init_presidio()

    assert app._analyzer is not None
    assert app._nlp_ja is not None

    def spans(nlp):
        doc = nlp("田中太郎さんの住所は東京都新宿区西新宿1丁目2番3号です。")
        return [(ent.start_char, ent.end_char, ent.label_) for ent in doc.ents]

    expected = spans(spacy.load("pleno_anonymize_ja"))
    assert expected
    assert spans(app._nlp_ja) == expected


def test_app_does_not_resolve_models_by_filesystem_path():
    """Guard against the regressed pattern coming back via copy-paste."""
    from pathlib import Path

    src = (Path(__file__).resolve().parent.parent / "src" / "app.py").read_text()
    assert "packages/models" not in src, (
        "_init_presidio must not look up models via a filesystem path; "
        "use spacy.load(<package_name>) instead."
    )
