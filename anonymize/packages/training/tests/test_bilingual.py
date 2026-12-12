"""Corpus and scoring checks without fitting a model or contacting RunPod."""

import json
from itertools import combinations

import pytest
import spacy
from pleno_ner_training import augment_en_data, prepare_bilingual
from pleno_ner_training.evaluate import ACCEPTANCE_CRITERIA
from pleno_ner_training.evaluate_bilingual import evaluate, score_slice
from pleno_ner_training.prepare_bilingual import (
    SLICES,
    align,
    english_components,
    mix,
    normalize,
    partition,
    prepare,
    sources,
    split_sources,
)
from spacy.tokens import DocBin


def test_japanese_full_english_components_and_mixed_offsets():
    ja = {
        "text": "山田太郎さん。",
        "entities": [{"start": 0, "end": 4, "label": "PERSON"}],
    }
    en = english_components(
        augment_en_data._build_doc(
            "{person}: {address}",
            person="Jane Smith",
            address="456 Oak Avenue, Suite 200, San Francisco, CA 94102",
        )
    )
    doc, failures = align(spacy.blank("ja"), mix(ja, en))
    assert failures == 0
    assert [span.text for span in doc.ents if span.label_ == "PERSON"] == [
        "山田太郎",
        "Jane",
        "Smith",
    ]
    assert [span.text for span in doc.ents if span.label_ == "ADDRESS"] == [
        "456",
        "Oak Avenue",
        "Suite 200",
        "San Francisco",
        "CA",
        "94102",
    ]


def test_alignment_fails_whole_document_without_expansion():
    row = {
        "text": "Alice Smith",
        "entities": [
            {"start": 0, "end": 3, "label": "PERSON"},
            {"start": 6, "end": 11, "label": "PERSON"},
        ],
    }
    assert align(spacy.blank("ja"), row) == (None, 1)
    row["entities"][1]["start"] = 2
    with pytest.raises(ValueError, match="overlapping"):
        partition(row)


def test_duplicate_and_template_groups_are_global():
    first = {
        "text": "Name: Alice",
        "entities": [{"start": 6, "end": 11, "label": "PERSON"}],
    }
    second = {
        "text": "ＮＡＭＥ:  Bob",
        "entities": [{"start": 7, "end": 10, "label": "PERSON"}],
    }
    assert partition(first) == partition(second)
    duplicate = {"text": "  ＮＡＭＥ:  ALICE", "entities": []}
    splits, duplicates = split_sources(
        [("ja", [first], False), ("en", [duplicate], False)], 42
    )
    assert duplicates == {"en": 1}
    assert all(not slices["en"] for slices in splits.values())


def test_fit_and_raw_test_never_share_sources(tmp_path):
    splits, duplicates = split_sources(sources(300, 0, 42), 42)
    report = prepare(tmp_path, count=300, faker_count=0, seed=42)
    assert report["duplicates"] == duplicates
    assert duplicates["ja"] and duplicates["en"]
    test = json.loads((tmp_path / "test.json").read_text(encoding="utf-8"))
    assert test == splits["test"]
    nlp = spacy.blank("ja")
    texts = {}
    for split, slices in splits.items():
        mono = {row["text"] for name in ("ja", "en") for row in slices[name]}
        for row in slices["mixed"]:
            assert any(
                row["text"].startswith(source + "\n")
                and row["text"][len(source) + 1 :] in mono
                for source in mono
            )
        texts[split] = {
            normalize(row["text"]) for rows in slices.values() for row in rows
        }
        for name in SLICES:
            assert (
                report[split][name]["kept_labels"].keys()
                >= ACCEPTANCE_CRITERIA[name].keys()
            )
        if split != "test":
            docs = list(
                DocBin()
                .from_disk(tmp_path / "fit" / f"{split}.spacy")
                .get_docs(nlp.vocab)
            )
            assert len(docs) == sum(
                stats["kept_docs"] for stats in report[split].values()
            )
            assert {normalize(doc.text) for doc in docs} <= texts[split]
            assert all(
                [token.text for token in doc]
                == [token.text for token in nlp.make_doc(doc.text)]
                for doc in docs
            )
    for left, right in combinations(texts.values(), 2):
        assert left.isdisjoint(right)


def test_held_out_boundary_miss_counts_as_false_negative(tmp_path, monkeypatch):
    original = split_sources(sources(300, 0, 42), 42)
    row = {"text": "Alice", "entities": [{"start": 0, "end": 3, "label": "PERSON"}]}
    original[0]["test"]["en"].append(row)
    monkeypatch.setattr(prepare_bilingual, "split_sources", lambda *args: original)
    report = prepare(tmp_path, count=300, faker_count=0, seed=42)
    assert report["test"]["en"]["unaligned_docs"] >= 1
    assert report["test"]["en"]["excluded_docs"] == 0
    assert row in json.loads((tmp_path / "test.json").read_text())["en"]
    scores = score_slice(spacy.blank("ja"), [row])
    assert scores["ents_per_type"]["PERSON"]["support"] == 1
    assert scores["ents_r"] == 0


@pytest.mark.parametrize("failing", SLICES)
def test_no_slice_can_hide_a_failure(failing):
    nlp = spacy.blank("ja")
    values = ["Alice", "Tokyo", "Apple", "1990", "ABC"]
    labels = ACCEPTANCE_CRITERIA["ja"]
    patterns = [
        {"label": label, "pattern": value}
        for label, value in zip(labels, values, strict=True)
    ]
    nlp.add_pipe("entity_ruler").add_patterns(patterns)
    text = " ".join(values)
    good = {
        "text": text,
        "entities": [
            {"label": span.label_, "start": span.start_char, "end": span.end_char}
            for span in nlp(text).ents
        ],
    }
    slices = {name: [good] for name in SLICES}
    slices[failing] = [{"text": text, "entities": []}]
    result = evaluate(nlp, slices)
    assert result["passed"] is False
    assert {
        name for name, stats in result["slices"].items() if not stats["passed"]
    } == {failing}
