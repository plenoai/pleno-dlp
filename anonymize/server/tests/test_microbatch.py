"""Micro-batching of /api/analyze: same results, bounded queue, isolated failures."""

import asyncio
import gc
import logging
import random
import threading
import weakref
from collections.abc import Iterator
from types import SimpleNamespace

import httpx
import pytest
import spacy
import src.app as app_module
from fastapi import HTTPException
from pleno_anonymize._local import PLENO_NER_LABELS
from presidio_analyzer import AnalyzerEngine
from src.microbatch import (
    BatchConfig,
    BatchDeadlineExceeded,
    BatchUnavailable,
    MicroBatcher,
)


def _pipeline(language: str) -> spacy.Language:
    """An untrained NER model: arbitrary but deterministic entities, no download."""
    spacy.util.fix_random_seed(0)
    nlp = spacy.blank(language)
    ner = nlp.add_pipe("ner")
    for label in PLENO_NER_LABELS:
        ner.add_label(label)
    nlp.initialize()
    return nlp


@pytest.fixture(scope="module")
def real_analyzer() -> Iterator[AnalyzerEngine]:
    """The analyzer the server builds, except for the NER weights."""
    pipelines = {
        "pleno_anonymize_ja": _pipeline("ja"),
        "pleno_anonymize_en": _pipeline("en"),
    }
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(spacy, "load", pipelines.__getitem__)
        for name in ("_nlp_ja", "_nlp_en", "_analyzer", "_anonymizer"):
            patch.setattr(app_module, name, None)
        yield app_module.get_analyzer()


class FakeAnalyzer:
    """Returns the text it was asked about; "bad" texts fail."""

    def __init__(self):
        self.batches: list[tuple[str, list[str]]] = []
        self.analyzed: list[str] = []
        self.nlp_engine = self
        self.gate = threading.Event()
        self.gate.set()
        self.started = threading.Event()

    def process_batch(self, texts, language, batch_size):
        self.batches.append((language, list(texts)))
        for text in texts:
            if "bad" in text:
                raise ValueError(f"cannot process {text}")
            yield text, f"artifacts:{text}"

    def analyze(self, text, language, entities, nlp_artifacts):
        self.started.set()
        self.gate.wait(10)
        self.analyzed.append(text)
        if "bad" in text:
            raise ValueError(f"cannot process {text}")
        assert nlp_artifacts in (None, f"artifacts:{text}")
        return [(text, language, entities)]


async def _block(batcher: MicroBatcher, fake: FakeAnalyzer) -> asyncio.Task:
    """Occupy the worker so that later requests queue up."""
    fake.gate.clear()
    fake.started.clear()
    task = asyncio.create_task(batcher.analyze("blocker", "ja"))
    await asyncio.to_thread(fake.started.wait, 10)
    return task


async def _settle() -> None:
    for _ in range(5):
        await asyncio.sleep(0)


def _config(**overrides) -> BatchConfig:
    return BatchConfig(**overrides)


# --- configuration ---------------------------------------------------------


def test_disabled_unless_requested():
    assert BatchConfig.from_env({}) is None
    assert BatchConfig.from_env({"ANALYZE_BATCH_ENABLED": "0"}) is None


def test_limits_come_from_the_environment():
    env = {"ANALYZE_BATCH_ENABLED": "1", "ANALYZE_BATCH_MAX_DOCS": "3"}
    assert BatchConfig.from_env(env) == BatchConfig(max_docs=3)


@pytest.mark.parametrize(
    "env",
    [
        {"ANALYZE_BATCH_ENABLED": "yes"},
        {"ANALYZE_BATCH_ENABLED": "1", "ANALYZE_BATCH_MAX_DOCS": "0"},
        {"ANALYZE_BATCH_ENABLED": "1", "ANALYZE_BATCH_MAX_DOCS": "many"},
        {"ANALYZE_BATCH_ENABLED": "1", "ANALYZE_BATCH_MAX_BYTES": "100"},
    ],
)
def test_invalid_configuration_fails(env):
    with pytest.raises(ValueError):
        BatchConfig.from_env(env)


# --- grouping --------------------------------------------------------------


def test_groups_by_language_and_returns_each_caller_its_own_result():
    async def run():
        fake = FakeAnalyzer()
        batcher = MicroBatcher(lambda: fake, _config())
        blocker = await _block(batcher, fake)
        requests = [("a", "ja", None), ("b", "en", None), ("c", "ja", ("PERSON",))]
        tasks = [asyncio.create_task(batcher.analyze(*r)) for r in requests]
        await _settle()
        fake.gate.set()
        results = await asyncio.gather(*tasks)
        await blocker
        await batcher.aclose()
        return fake, results

    fake, results = asyncio.run(run())
    assert fake.batches == [("ja", ["a", "c"])]
    assert results == [
        [("a", "ja", None)],
        [("b", "en", None)],
        [("c", "ja", ["PERSON"])],
    ]


@pytest.mark.parametrize(
    ("limits", "sizes"),
    [
        ({"max_docs": 2}, [2, 2, 1]),
        ({"max_bytes": 30, "max_doc_bytes": 10}, [3, 2]),
    ],
)
def test_batches_respect_document_and_byte_limits(limits, sizes):
    async def run():
        fake = FakeAnalyzer()
        batcher = MicroBatcher(lambda: fake, _config(**limits))
        blocker = await _block(batcher, fake)
        tasks = [
            asyncio.create_task(batcher.analyze(f"{i}" * 10, "ja")) for i in range(5)
        ]
        await _settle()
        fake.gate.set()
        await asyncio.gather(blocker, *tasks)
        await batcher.aclose()
        return fake

    fake = asyncio.run(run())
    # A batch of one skips process_batch.
    assert [len(texts) for _, texts in fake.batches] == [n for n in sizes if n > 1]


def test_size_limit_counts_utf8_bytes():
    batcher = MicroBatcher(FakeAnalyzer, _config(max_doc_bytes=6))
    assert batcher.accepts("山田")
    assert not batcher.accepts("山田a")
    assert batcher.accepts("\ud800")


# --- failures --------------------------------------------------------------


def test_one_bad_document_fails_only_its_own_request(caplog):
    async def run():
        fake = FakeAnalyzer()
        batcher = MicroBatcher(lambda: fake, _config())
        blocker = await _block(batcher, fake)
        tasks = [
            asyncio.create_task(batcher.analyze(text, "ja"))
            for text in ("good1", "bad", "good2")
        ]
        await _settle()
        fake.gate.set()
        results = await asyncio.gather(*tasks, return_exceptions=True)
        await blocker
        await batcher.aclose()
        return results

    with caplog.at_level(logging.DEBUG):
        first, second, third = asyncio.run(run())
    assert first == [("good1", "ja", None)]
    assert isinstance(second, ValueError)
    assert third == [("good2", "ja", None)]
    assert "analyze_batch_fallback" in caplog.text
    # The exception message quotes the document, so it must not be logged.
    assert "bad" not in caplog.text
    assert "good" not in caplog.text


def test_mismatched_batch_output_is_not_used():
    class Dropping(FakeAnalyzer):
        def process_batch(self, texts, language, batch_size):
            yield texts[1], f"artifacts:{texts[1]}"

    async def run():
        fake = Dropping()
        batcher = MicroBatcher(lambda: fake, _config())
        blocker = await _block(batcher, fake)
        tasks = [asyncio.create_task(batcher.analyze(t, "ja")) for t in ("a", "b")]
        await _settle()
        fake.gate.set()
        await blocker
        results = await asyncio.gather(*tasks)
        await batcher.aclose()
        return results

    assert asyncio.run(run()) == [[("a", "ja", None)], [("b", "ja", None)]]


def test_analyzer_failure_reaches_every_caller():
    def broken():
        raise OSError("no model")

    async def run():
        batcher = MicroBatcher(broken, _config())
        results = await asyncio.gather(
            *(batcher.analyze(t, "ja") for t in "abc"), return_exceptions=True
        )
        await batcher.aclose()
        return results

    assert [type(r) for r in asyncio.run(run())] == [OSError] * 3


def test_pending_requests_are_bounded():
    async def run():
        fake = FakeAnalyzer()
        batcher = MicroBatcher(lambda: fake, _config(max_pending=2))
        blocker = await _block(batcher, fake)
        queued = asyncio.create_task(batcher.analyze("queued", "ja"))
        await _settle()
        with pytest.raises(BatchUnavailable):
            await batcher.analyze("refused", "ja")
        fake.gate.set()
        await asyncio.gather(blocker, queued)
        # Capacity returns once the queue drains.
        assert await batcher.analyze("later", "ja")
        await batcher.aclose()

    asyncio.run(run())


def test_deadline_and_cancellation_drop_queued_text():
    async def run():
        fake = FakeAnalyzer()
        batcher = MicroBatcher(lambda: fake, _config(deadline_ms=200))
        blocker = await _block(batcher, fake)
        cancelled = asyncio.create_task(batcher.analyze("cancelled", "ja"))
        late = asyncio.create_task(batcher.analyze("late", "ja"))
        await _settle()
        cancelled.cancel()
        with pytest.raises(asyncio.CancelledError):
            await cancelled
        assert [item.text for item in batcher._queue] == ["late"]
        with pytest.raises(BatchDeadlineExceeded):
            await late
        assert not batcher._queue
        with pytest.raises(BatchDeadlineExceeded):
            await blocker
        fake.gate.set()
        assert await batcher.analyze("next", "ja") == [("next", "ja", None)]
        await batcher.aclose()
        return fake

    assert asyncio.run(run()).analyzed == ["blocker", "next"]


def test_shutdown_refuses_queued_requests_and_finishes_the_running_one():
    async def run():
        fake = FakeAnalyzer()
        batcher = MicroBatcher(lambda: fake, _config())
        blocker = await _block(batcher, fake)
        queued = asyncio.create_task(batcher.analyze("queued", "ja"))
        await _settle()
        closing = asyncio.create_task(batcher.aclose())
        await _settle()
        with pytest.raises(BatchUnavailable):
            await queued
        with pytest.raises(BatchUnavailable):
            await batcher.analyze("new", "ja")
        assert not closing.done()
        fake.gate.set()
        await closing
        assert await blocker == [("blocker", "ja", None)]

    asyncio.run(run())


def test_idle_batcher_retains_no_request():
    class Text(str):
        """A plain str cannot be weakly referenced."""

    async def run():
        fake = SimpleNamespace(nlp_engine=None, analyze=lambda **_: [])
        batcher = MicroBatcher(lambda: fake, _config())
        text = Text("secret")
        ref = weakref.ref(text)
        await batcher.analyze(text, "ja")
        del text
        await _settle()
        gc.collect()
        assert ref() is None
        await batcher.aclose()

    asyncio.run(run())


# --- /api/analyze ----------------------------------------------------------


@pytest.fixture
def served(monkeypatch, real_analyzer):
    monkeypatch.setattr(app_module, "_analyzer", real_analyzer)
    app_module._analyze_cache.clear()
    yield
    app_module._analyze_cache.clear()


async def _post_all(bodies: list[dict]) -> list[tuple[int, object]]:
    transport = httpx.ASGITransport(app=app_module.app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        responses = await asyncio.gather(
            *(client.post("/api/analyze", json=body) for body in bodies)
        )
    return [(r.status_code, r.text) for r in responses]


def _bodies() -> list[dict]:
    rng = random.Random(0)
    fragments = {
        "ja": [
            "担当は山田太郎です。",
            "電話は090-1234-5678です。",
            "東京都港区に住む。",
        ],
        "en": ["John Smith called.", "Mail john@example.com.", "SSN 078-05-1120."],
    }
    bodies = []
    for i in range(60):
        language = rng.choice(["ja", "en"])
        source = fragments[rng.choice(["ja", "en", language])]
        text = f"{i} " + "".join(rng.choices(source, k=rng.choice([1, 2, 10, 60])))
        entities = rng.choice([None, None, ["EMAIL_ADDRESS"], ["PERSON"], []])
        bodies.append({"text": text, "language": language, "entities": entities})
    bodies += [
        {"text": " ", "language": "ja"},
        {"text": "。\n\u3000。", "language": "ja"},
        {"text": "ok", "language": "en"},
        {"text": "x" * 20_000, "language": "en"},
        # Error paths: validation, and a filter no recognizer supports.
        {"text": "", "language": "ja"},
        {"text": "a", "language": "fr"},
        {"text": "山田太郎", "language": "ja", "entities": ["NO_SUCH_ENTITY"]},
    ]
    return bodies


def test_responses_equal_the_unbatched_ones(served, monkeypatch, real_analyzer):
    bodies = _bodies()

    async def unbatched():
        return [(await _post_all([body]))[0] for body in bodies]

    async def batched():
        sizes = []
        process_batch = real_analyzer.nlp_engine.process_batch

        def record(texts, **kwargs):
            sizes.append(len(texts))
            return process_batch(texts, **kwargs)

        monkeypatch.setattr(real_analyzer.nlp_engine, "process_batch", record)
        batcher = MicroBatcher(app_module.get_analyzer, _config(max_pending=100))
        monkeypatch.setattr(app_module, "_batcher", batcher)
        responses = await _post_all(bodies)
        await batcher.aclose()
        return responses, sizes

    expected = asyncio.run(unbatched())
    app_module._analyze_cache.clear()
    actual, sizes = asyncio.run(batched())
    assert actual == expected
    assert max(sizes) > 1
    assert {status for status, _ in expected} == {200, 422, 500}
    assert (200, "[]") in expected


@pytest.mark.parametrize(
    ("error", "status"), [(BatchUnavailable, 503), (BatchDeadlineExceeded, 504)]
)
def test_refusals_are_errors_not_empty_findings(served, monkeypatch, error, status):
    class Refusing:
        def accepts(self, text):
            return True

        async def analyze(self, *args):
            raise error

    monkeypatch.setattr(app_module, "_batcher", Refusing())
    with pytest.raises(HTTPException) as caught:
        asyncio.run(app_module._analyze_default("山田太郎", "ja", None))
    assert caught.value.status_code == status
    [(actual, text)] = asyncio.run(_post_all([{"text": "山田太郎"}]))
    assert actual == status
    assert "山田" not in text


def test_long_text_bypasses_the_batcher(served, monkeypatch):
    batcher = MicroBatcher(app_module.get_analyzer, _config())

    async def unexpected(*args):
        raise AssertionError("long text must not be batched")

    monkeypatch.setattr(batcher, "analyze", unexpected)
    monkeypatch.setattr(app_module, "_batcher", batcher)
    [(status, _)] = asyncio.run(_post_all([{"text": "山" * 2_000}]))
    assert status == 200


def test_both_paths_share_one_cache(served, monkeypatch, real_analyzer):
    batcher = MicroBatcher(app_module.get_analyzer, _config())
    monkeypatch.setattr(app_module, "_batcher", batcher)
    first = asyncio.run(_post_all([{"text": "山田太郎"}]))

    def unexpected(**kwargs):
        raise AssertionError("cached text must not be analyzed again")

    monkeypatch.setattr(real_analyzer, "analyze", unexpected)
    assert asyncio.run(_post_all([{"text": "山田太郎"}])) == first
    monkeypatch.setattr(app_module, "_batcher", None)
    assert asyncio.run(_post_all([{"text": "山田太郎"}])) == first


def test_cache_evicts_the_least_recently_used_entry():
    cache = app_module._AnalyzeCache(maxsize=2)
    cache.put(("a",), [])
    cache.put(("b",), [1])
    assert cache.get(("a",)) == []
    cache.put(("c",), [2])
    assert cache.get(("b",)) is None
    assert cache.get(("a",)) == []


def test_concurrent_japanese_requests_succeed_unbatched(served):
    """SudachiPy raised "Already borrowed" and requests failed with HTTP 500."""
    bodies = [{"text": f"{i} 担当は山田太郎です。" * 20} for i in range(100)]
    responses = asyncio.run(_post_all(bodies))
    assert {status for status, _ in responses} == {200}


@pytest.mark.parametrize("enabled", ["0", "1"])
def test_lifespan_starts_and_stops_the_batcher(monkeypatch, enabled):
    monkeypatch.setenv("ANALYZE_BATCH_ENABLED", enabled)
    monkeypatch.setattr(app_module, "_init_presidio", lambda: None)
    monkeypatch.setattr(app_module, "_get_openai_pf_pipeline", lambda: None)

    async def run():
        async with app_module.lifespan(app_module.app):
            assert (app_module._batcher is not None) == (enabled == "1")
        assert app_module._batcher is None

    asyncio.run(run())
