"""Exercise the installed-wheel policy without downloading any NER models."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Lock
from time import sleep
from unittest.mock import call, patch

import pytest
import spacy
from pleno_anonymize import scan_paths
from pleno_anonymize._local import LocalEngine, load_ner_model
from spacy.lang.ja import JapaneseTokenizer


@pytest.mark.parametrize(
    ("model_name", "version", "expected_kwargs"),
    [
        ("pleno_anonymize_ja", "0.2.0", {"exclude": ["vocab"]}),
        ("pleno_anonymize_ja", "0.3.0", {"exclude": ["vocab"]}),
        ("pleno_anonymize_ja", "0.3.0+custom", {}),
        ("pleno_anonymize_ja", "0.4.0", {}),
        ("pleno_anonymize_ja", None, {}),
        ("pleno_anonymize_en", "0.3.0", {}),
        ("pleno_anonymize_ja_custom", "0.3.0", {}),
    ],
)
def test_load_ner_model(mocker, model_name, version, expected_kwargs):
    lookup = mocker.patch("spacy.util.get_package_version", return_value=version)
    load = mocker.patch("spacy.load")

    assert load_ner_model(model_name) is load.return_value
    load.assert_called_once_with(model_name, **expected_kwargs)
    if model_name == "pleno_anonymize_ja":
        lookup.assert_called_once_with(model_name)
    else:
        lookup.assert_not_called()


def test_local_engine_loads_both_models_with_shared_policy(mocker):
    mocker.patch("pleno_anonymize._local.is_installed", return_value=True)
    mocker.patch("spacy.util.get_package_version", return_value="0.3.0")
    load = mocker.patch("spacy.load", return_value=spacy.blank("en"))

    LocalEngine(languages=("ja", "en"), auto_download=False).warmup()

    assert load.call_args_list == [
        call("pleno_anonymize_ja", exclude=["vocab"]),
        call("pleno_anonymize_en"),
    ]


def test_missing_model_without_download_keeps_blank_tokenizer(mocker):
    mocker.patch("pleno_anonymize._local.is_installed", return_value=False)
    mocker.patch("pleno_anonymize._models.is_installed", return_value=False)
    blank = mocker.spy(spacy, "blank")
    load = mocker.patch("spacy.load")

    LocalEngine(auto_download=False).warmup()

    blank.assert_called_once_with("ja")
    load.assert_not_called()


@pytest.mark.parametrize("installed", [True, False], ids=["wheel", "blank"])
def test_parallel_japanese_scan_matches_serial_without_skips(
    mocker, monkeypatch, tmp_path, installed
):
    for index in range(12):
        (tmp_path / f"{index}.txt").write_text(
            f"電話番号：090-1234-{index:04d}", encoding="utf-8"
        )
    japanese = spacy.blank("ja")
    mocker.patch("pleno_anonymize._local.is_installed", return_value=installed)
    mocker.patch("pleno_anonymize._local.ensure", return_value=None)
    mocker.patch("spacy.util.get_package_version", return_value="0.3.0+fp16")

    def slow_load(*args, **kwargs):
        sleep(0.02)
        return japanese

    load = mocker.patch(
        "spacy.load" if installed else "spacy.blank", side_effect=slow_load
    )
    tokenize = JapaneseTokenizer.__call__
    borrowed = Lock()

    def exclusive_tokenize(tokenizer, text):
        if not borrowed.acquire(blocking=False):
            raise RuntimeError("Already borrowed")
        try:
            sleep(0.005)
            return tokenize(tokenizer, text)
        finally:
            borrowed.release()

    monkeypatch.setattr(JapaneseTokenizer, "__call__", exclusive_tokenize)
    engine = LocalEngine(auto_download=False)
    parallel = scan_paths(engine, [tmp_path], workers=4, entities=["PHONE_NUMBER"])
    load.assert_called_once()
    assert parallel.skipped_files == 0
    assert parallel.scanned_files == parallel.total_findings == 12
    assert parallel == scan_paths(
        engine, [tmp_path], workers=1, entities=["PHONE_NUMBER"]
    )


def test_japanese_engine_retries_after_initialization_and_tokenizer_errors(mocker):
    mocker.patch("pleno_anonymize._local.is_installed", return_value=True)
    load = mocker.patch("spacy.load", side_effect=[OSError("load"), spacy.blank("ja")])
    engine = LocalEngine(auto_download=False)
    with pytest.raises(OSError, match="load"):
        engine.warmup()
    with (
        patch.object(
            JapaneseTokenizer, "__call__", side_effect=RuntimeError("tokenize")
        ),
        pytest.raises(RuntimeError, match="tokenize"),
    ):
        engine.analyze("電話：090-1234-5678", entities=["PHONE_NUMBER"])

    assert engine.analyze("電話：090-1234-5678", entities=["PHONE_NUMBER"])
    assert load.call_count == 2


def test_distinct_japanese_models_can_tokenize_in_parallel(mocker, monkeypatch):
    mocker.patch("spacy.load", side_effect=[spacy.blank("ja"), spacy.blank("ja")])
    models = [load_ner_model("pleno_anonymize_ja") for _ in range(2)]
    tokenize = JapaneseTokenizer.__call__
    overlap = Barrier(2, timeout=5)

    def concurrent_tokenize(tokenizer, text):
        overlap.wait()
        return tokenize(tokenizer, text)

    monkeypatch.setattr(JapaneseTokenizer, "__call__", concurrent_tokenize)
    with ThreadPoolExecutor(max_workers=2) as pool:
        documents = list(pool.map(lambda model: model("東京都"), models))
    assert [doc.text for doc in documents] == ["東京都", "東京都"]


def test_english_and_custom_tokenizers_are_not_wrapped(mocker):
    english = spacy.blank("en")
    custom = spacy.blank("ja")
    custom.tokenizer = spacy.tokenizer.Tokenizer(custom.vocab)
    mocker.patch("spacy.load", side_effect=[english, custom])
    for name, model in [("pleno_anonymize_en", english), ("custom_ja", custom)]:
        original = model.tokenizer
        assert load_ner_model(name).tokenizer is original
