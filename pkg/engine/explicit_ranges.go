package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"

	"github.com/plenoai/pleno-dlp/pkg/decoder"
	"github.com/plenoai/pleno-dlp/pkg/detectors"
	"github.com/plenoai/pleno-dlp/pkg/sources"
)

type explicitRange struct {
	start, end           int64
	newlines             int
	repeated             bool
	inlineKnown, allowed bool
}

type overlapKey struct {
	detector   int
	start, end int64
	raw, rawV2 [sha256.Size]byte
}

type rangeOverlap struct {
	start             int64
	more              bool
	previous, current map[overlapKey]int
}

func (overlap *rangeOverlap) advance(start int64, more bool) {
	overlap.start, overlap.more = start, more
	overlap.previous, overlap.current = overlap.current, overlap.previous
	clear(overlap.current)
}

func (overlap *rangeOverlap) repeated(detector int, span explicitRange, result detectors.Result) bool {
	if overlap == nil {
		return false
	}
	leading := span.end-overlap.start <= windowOverlap && len(overlap.previous) != 0
	trailing := overlap.more && span.start-overlap.start >= windowStepSize
	if !leading && !trailing {
		return false
	}
	key := overlapKey{detector, span.start, span.end, sha256.Sum256(result.Raw), sha256.Sum256(result.RawV2)}
	if leading && overlap.previous[key] > 0 {
		overlap.previous[key]--
		return true
	}
	if trailing {
		if overlap.current == nil {
			overlap.current = make(map[overlapKey]int)
		}
		overlap.current[key]++
	}
	return false
}

func (engine *Engine) explicitRanges(ctx context.Context, chunk *sources.Chunk, variant decoder.Variant, stream bool, base streamWindowBase, detector, winStart int, data []byte, results []detectors.Result, positions []detectors.ResultPosition) []explicitRange {
	ranges := make([]explicitRange, len(results))
	if len(results) != len(positions) {
		return ranges
	}
	var decoded [][2]int64
	if !stream && variant.Source != "" {
		decoded = make([][2]int64, len(results))
	}
	offset := base.offset + int64(variant.Offset) + int64(winStart)
	lines, cursor := base.newlines, 0
	if variant.Source == "" && winStart > 0 {
		lines += bytes.Count(variant.Data[:winStart], []byte{'\n'})
	}
	for index, position := range positions {
		result := results[index]
		source := position.Source
		if source == nil {
			source = result.Raw
		}
		if len(result.Raw) == 0 || position.Start < 0 || position.End <= position.Start || position.End > int64(len(data)) || !bytes.Equal(data[position.Start:position.End], source) {
			continue
		}
		span := &ranges[index]
		span.start, span.end = offset+position.Start, offset+position.End
		span.repeated = base.overlap.repeated(detector, *span, result)
		if span.repeated {
			continue
		}
		if variant.Source == "" {
			start := int(position.Start)
			if start >= cursor {
				lines += bytes.Count(data[cursor:start], []byte{'\n'})
				cursor = start
			}
			span.newlines = lines - bytes.Count(data[start:cursor], []byte{'\n'})
			if stream && (base.offset == 0 || span.newlines-base.newlines >= 2) {
				window := variant.Data
				if base.overlap == nil {
					window = data
				}
				end := winStart + int(position.End)
				if base.overlap == nil || !base.overlap.more || bytes.IndexByte(window[end:], '\n') >= 0 {
					span.inlineKnown = true
					span.allowed = inlineAllowedAt(window, winStart+start, end, engine.inlineTokens...)
				}
			}
		} else if !stream {
			decoded[index] = [2]int64{span.start, span.end}
		}
	}
	if decoded != nil {
		size := int64(len(chunk.Data))
		mapped, valid, err := decoder.StreamSourceSpans(ctx, bytes.NewReader(chunk.Data), size, variant.Source, decoded)
		for index := range ranges {
			span := &ranges[index]
			if err != nil || !valid[index] || mapped[index][1] > size {
				span.start, span.end = 0, 0
				continue
			}
			span.start, span.end = mapped[index][0], mapped[index][1]
			span.newlines = bytes.Count(chunk.Data[:span.start], []byte{'\n'})
		}
	}
	return ranges
}

func (span explicitRange) locate(finding *Finding) {
	if uint64(span.end) <= uint64(^uint(0)>>1) {
		finding.RawSpan = &[2]int{int(span.start), int(span.end)}
	}
	chunk := *finding.Chunk
	if stdin := chunk.SourceMetadata.Stdin; stdin != nil && len(stdin.Locations) > 0 {
		if location, ok := stdin.Locations[span.newlines+1]; ok && location.Path != "" && location.Line > 0 {
			chunk.SourceMetadata.Stdin = nil
			chunk.SourceMetadata.Filesystem = &sources.FilesystemMeta{Path: location.Path, Line: location.Line}
		}
	} else if hasSourceLine(&chunk) {
		setChunkLine(&chunk, max(1, sourceLine(&chunk))+span.newlines)
	}
	finding.Chunk = &chunk
}

func (engine *Engine) emitExplicit(ctx context.Context, chunk *sources.Chunk, stream bool, cache *streamMatchCache, span explicitRange, finding Finding) {
	if stream && cache != nil && cache.pending != nil {
		batch := cache.pending
		if len(batch.findings) >= streamFindingBatchLimit {
			batch.flush(ctx, engine, chunk, cache)
		}
		if batch.explicit == nil {
			batch.explicit = make(map[int]explicitRange)
		}
		batch.explicit[len(batch.findings)] = span
		batch.append(finding)
		return
	}
	if !stream && span.end > span.start && span.end <= int64(len(chunk.Data)) {
		span.locate(&finding)
		finding.InlineAllowed = inlineAllowedAt(chunk.Data, int(span.start), int(span.end), engine.inlineTokens...)
	}
	engine.sink.Emit(finding)
}

type rangeRegion struct {
	offset int64
	data   []byte
}

func (batch *streamFindingBatch) resolveExplicit(ctx context.Context, engine *Engine, chunk *sources.Chunk, cache *streamMatchCache, finding *Finding, span explicitRange) {
	span.locate(finding)
	if span.inlineKnown {
		finding.InlineAllowed = span.allowed
		return
	}
	allowed, err := batch.inlineRegion.allowed(ctx, cache, span, engine.inlineTokens)
	if err != nil {
		engine.recordStreamDecodedErr(ctx, chunk, err)
		return
	}
	finding.InlineAllowed = allowed
}

func (region *rangeRegion) allowed(ctx context.Context, cache *streamMatchCache, span explicitRange, tokens [][]byte) (bool, error) {
	if span.end-span.start <= streamInlineRadius {
		data, start, end, err := region.contextBytes(ctx, cache, span.start, span.end)
		return err == nil && inlineAllowedAt(data, start, end, tokens...), err
	}
	data, first, _, err := region.contextBytes(ctx, cache, span.start, span.start+1)
	if err != nil || inlineAllowedAt(data, first, first+1, tokens...) {
		return err == nil, err
	}
	data, last, _, err := region.contextBytes(ctx, cache, span.end-1, span.end)
	return err == nil && sameLine(data[lineStart(data, last):lineEnd(data, last)], tokens), err
}

func (region *rangeRegion) contextBytes(ctx context.Context, cache *streamMatchCache, start, end int64) ([]byte, int, int, error) {
	lo, hi := max(0, start-streamInlineRadius), end+min(cache.size-end, streamInlineRadius)
	if lo < region.offset || hi > region.offset+int64(len(region.data)) {
		limit := hi + min(cache.size-hi, maxWindowSize)
		length := int(limit - lo)
		if cap(region.data) < length {
			region.data = make([]byte, 0, length)
		}
		region.data = region.data[:0]
		region.offset = lo
		for len(region.data) < length {
			if err := ctx.Err(); err != nil {
				return nil, 0, 0, err
			}
			until := min(length, len(region.data)+maxWindowSize)
			block := region.data[len(region.data):until]
			got, err := cache.reader.ReadAt(block, lo+int64(len(region.data)))
			if err != nil && !(errors.Is(err, io.EOF) && got == len(block)) {
				return nil, 0, 0, err
			}
			if got != len(block) {
				return nil, 0, 0, io.ErrUnexpectedEOF
			}
			region.data = region.data[:until]
		}
	}
	data := region.data[lo-region.offset : hi-region.offset]
	return data, int(start - lo), int(end - lo), nil
}
