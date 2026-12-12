"""Exercise the installed-wheel policy without downloading any NER models."""

from unittest.mock import call

import pytest
import spacy
from pleno_anonymize._local import LocalEngine, load_ner_model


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
