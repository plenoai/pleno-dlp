"""Check the compact storage format without downloading or training a model."""

import importlib.util
import json
import os
import shutil
from pathlib import Path
from zipfile import ZipFile

import numpy as np
import pytest
import spacy
import srsly

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "compact_spacy", ROOT / "scripts/compact_spacy.py"
)
assert spec is not None and spec.loader is not None
compact = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compact)


@pytest.fixture(scope="module")
def source(tmp_path_factory):
    path = tmp_path_factory.mktemp("model")
    config = spacy.util.load_config(
        ROOT / "configs/train_cnn.cfg",
        overrides={
            "nlp.lang": "en",
            "components.tok2vec.model.width": 8,
            "components.tok2vec.model.depth": 1,
            "components.tok2vec.model.embed_size": 64,
            "components.ner.model.hidden_width": 8,
        },
    )
    nlp = spacy.util.load_model_from_config(config, auto_fill=True)
    nlp.get_pipe("ner").add_label("PERSON")
    nlp.initialize()
    nlp.vocab.strings.add("unneeded-string")
    nlp.to_disk(path)
    return path


def test_round_trip(source, tmp_path):
    data = tmp_path / "raw.json"
    data.write_text('[{"text":"Alice", "entities": []}]', encoding="utf-8")
    output = tmp_path / "result"
    args = ["build", str(source), str(output), str(data), str(data)]
    assert compact.main(args) == 0
    report = json.loads((output / "report.json").read_text("utf-8"))
    assert report["documents"] == 2
    assert report["unique_texts"] == 1
    assert report["fp32"]["changed_documents"] == 0
    assert report["restored"]["changed_documents"] == 0
    assert (
        report["packed"]["bytes"] < report["fp32"]["bytes"] < report["source"]["bytes"]
    )
    assert "unneeded-string" in (source / "vocab/strings.json").read_text("utf-8")
    assert (output / "fp32/vocab/strings.json").read_bytes() == b"[]"
    assert "Alice" not in (output / "report.json").read_text("utf-8")

    standalone = tmp_path / "standalone"
    assert compact.main(["restore", str(output / "packed"), str(standalone)]) == 0
    assert spacy.load(standalone)("Alice").text == "Alice"
    payload = 0
    for component in ("tok2vec", "ner"):
        file = Path(component) / "model"
        assert (source / file).read_bytes() == (output / "fp32" / file).read_bytes()
        assert (standalone / file).read_bytes() == (
            output / "restored" / file
        ).read_bytes()
        packed = output / "packed" / file.with_suffix(".fp16")
        assert not (output / "packed" / file).exists()
        states = [
            srsly.msgpack_loads(path.read_bytes())["params"]
            for path in (source / file, packed, standalone / file)
        ]
        for original, half, restored in zip(*states, strict=True):
            for key, weights in original.items():
                if weights is not None:
                    payload += half[key].nbytes
                    assert half[key].dtype == np.float16
                    assert restored[key].dtype == np.float32
                    np.testing.assert_array_equal(half[key], weights.astype(np.float16))
                    np.testing.assert_array_equal(restored[key], half[key])
    assert report["fp16_parameter_bytes"] == payload > 0
    assert report["fp32_parameter_bytes"] == 2 * payload


@pytest.mark.parametrize("feature", ["vectors", "lookups", "disabled", "extra"])
def test_unsupported_pipeline(source, tmp_path, feature):
    nlp = spacy.load(source)
    if feature == "vectors":
        nlp.vocab.set_vector("example", np.ones(8, dtype=np.float32))
    elif feature == "lookups":
        nlp.vocab.lookups.add_table("lexeme_norm", {"a": "b"})
    elif feature == "disabled":
        nlp.disable_pipe("ner")
    else:
        nlp.add_pipe("sentencizer")
    nlp.to_disk(tmp_path)
    with pytest.raises(ValueError, match=r"HashEmbedCNN|vectors or lookups"):
        compact.load_model(tmp_path)


def test_refuse_nonfinite_or_overflow_weights(source, tmp_path):
    state = srsly.msgpack_loads((source / "tok2vec/model").read_bytes())
    weights = next(layer for layer in state["params"] if "E" in layer)
    for value, error in [(np.inf, ValueError), (100_000, FloatingPointError)]:
        bad = tmp_path / str(value)
        (bad / "tok2vec").mkdir(parents=True)
        weights["E"] = np.array([value], dtype=np.float32)
        (bad / "tok2vec/model").write_bytes(srsly.msgpack_dumps(state))
        with pytest.raises(error):
            compact.convert_weights(bad, tmp_path / f"packed-{value}", restore=False)


def test_refuse_unsafe_outputs_and_empty_benchmarks(source, tmp_path):
    data = tmp_path / "empty.json"
    data.write_text("[]", encoding="utf-8")
    for target in (source, source / "out", tmp_path):
        with pytest.raises(SystemExit):
            compact.main(["build", str(source), str(target), str(data)])
    target = tmp_path / "result"
    with pytest.raises(ValueError, match="non-empty"):
        compact.main(["build", str(source), str(target), str(data)])
    assert not target.exists()


def test_restore_rejects_mislabeled_fp32(source, tmp_path):
    packed = tmp_path / "packed"
    (packed / "tok2vec").mkdir(parents=True)
    original = (source / "tok2vec/model").read_bytes()
    (packed / "tok2vec/model.fp16").write_bytes(original)
    target = tmp_path / "restored"
    with pytest.raises(ValueError, match="finite <f2"):
        compact.main(["restore", str(packed), str(target)])
    assert not target.exists()


def test_prediction_drift_exits_nonzero_and_keeps_report(source, tmp_path, monkeypatch):
    data = tmp_path / "raw.json"
    data.write_text('[{"text":"Alice", "entities": []}]', encoding="utf-8")
    output = tmp_path / "result"
    predictions = iter([set(), set(), {(0, 0, 5, "PERSON")}])
    monkeypatch.setattr(compact, "predict", lambda *_: next(predictions))
    assert compact.main(["build", str(source), str(output), str(data)]) == 1
    report = json.loads((output / "report.json").read_text("utf-8"))
    assert report["restored"]["changed_documents"] == 1
    assert report["restored"]["added_spans"] == 1


def test_report_detects_label_boundary_and_document_changes():
    baseline = {(0, 0, 3, "PERSON"), (1, 0, 3, "PERSON"), (2, 0, 3, "PERSON")}
    candidate = {(0, 0, 3, "PERSON"), (1, 0, 3, "ORG"), (2, 0, 4, "PERSON")}
    report = compact.compare(baseline, baseline, candidate)
    assert report["changed_documents"] == 2
    assert report["removed_spans"] == report["added_spans"] == 2
    assert report["per_label"]["PERSON"] == pytest.approx(
        {"p": 0.5, "r": 1 / 3, "f": 0.4}
    )
    assert report["per_label"]["ORG"]["p"] == 0.0


@pytest.fixture
def wheel_script(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / "scripts"))
    import compact_spacy_wheel

    return compact_spacy_wheel


def test_wheels_reject_other_models(wheel_script, source, tmp_path):
    output = tmp_path / "dist"
    with pytest.raises(ValueError, match="unmodified pleno_anonymize_ja"):
        wheel_script.main([str(source), str(output)])
    assert not output.exists()


def test_wheel_loader(wheel_script, source, tmp_path, monkeypatch):
    package = "sample_compact_ner"
    monkeypatch.setattr(wheel_script, "PACKAGE", package)
    model = shutil.copytree(source, tmp_path / "model")
    (model / "README.md").write_text("fixture", encoding="utf-8")
    dist = tmp_path / "dist"
    wheel_script.build_wheel(model, tmp_path / "build", dist, fp16=True)
    site = tmp_path / "site"
    with ZipFile(next(dist.glob("*.whl"))) as wheel:
        wheel.extractall(site)
    monkeypatch.syspath_prepend(str(site))
    saved = site / package / f"{package}-0.3.0+fp16" / "ner/model"
    original = saved.read_bytes()
    nlp = spacy.load(package, disable=["ner"])
    assert nlp.disabled == ["ner"]
    assert nlp.meta["version"] == "0.3.0+fp16"
    for _, component in nlp.components:
        for node in component.model.walk():
            for key in node.param_names:
                assert node.get_param(key).dtype == np.float32
    nlp.enable_pipe("ner")
    assert nlp("Alice").text == "Alice"
    assert saved.read_bytes() == original
    saved.write_bytes((model / "ner/model").read_bytes())
    with pytest.raises(ValueError, match="Expected FP16 parameter"):
        spacy.load(package)
    saved.unlink()
    with pytest.raises(FileNotFoundError):
        spacy.load(package, disable=["ner"])
    assert spacy.load(package, exclude=["ner"]).component_names == ["tok2vec"]


@pytest.mark.slow
def test_installed_ja_wheel(wheel_script):
    if not (path := os.environ.get("PLENO_COMPACT_JA_SOURCE")):
        pytest.skip("Requires a trusted JA 0.3.0 source and an installed local wheel")
    source = Path(path)
    wheel_script.verify_source(source)
    nlp = spacy.load(wheel_script.PACKAGE)
    assert nlp.meta["version"] in {"0.3.0+fp16", "0.3.0+fp32"}
    versions = ["0.10.0", "0.11.0", "0.12.0", "0.12.1-leak-fixed", "0.13.0-held-out"]
    benchmark = ROOT / "data/benchmark"
    texts = list(
        dict.fromkeys(
            row["text"]
            for version in versions
            for row in json.loads(
                (benchmark / f"v{version}/ja/raw.json").read_text("utf-8")
            )
        )
    )
    assert len(texts) == 604
    assert compact.predict(nlp, texts) == compact.predict(spacy.load(source), texts)
