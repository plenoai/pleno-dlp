package negcache

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"sync"
)

const capacity = 4096

type Cache struct {
	mu    sync.Mutex
	slots [capacity]slot
}

type slot struct {
	digest [sha256.Size]byte
	clean  bool
	busy   bool
	done   chan struct{}
}

func New(enabled bool) *Cache {
	if !enabled {
		return nil
	}
	return new(Cache)
}

func digest(text, language string) [sha256.Size]byte {
	hash := sha256.New()
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(language)))
	hash.Write(size[:])
	hash.Write([]byte(language))
	var block [4096]byte
	for len(text) != 0 {
		copied := copy(block[:], text)
		hash.Write(block[:copied])
		text = text[copied:]
	}
	var key [sha256.Size]byte
	hash.Sum(key[:0])
	return key
}

func Analyze[Finding any](ctx context.Context, cache *Cache, text, language string, infer func() ([]Finding, error)) ([]Finding, error) {
	if cache == nil {
		return infer()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	key := digest(text, language)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	entry := &cache.slots[binary.BigEndian.Uint16(key[:])%capacity]
	cache.mu.Lock()
	if entry.busy {
		if entry.digest != key {
			cache.mu.Unlock()
			return infer()
		}
		if entry.done == nil {
			entry.done = make(chan struct{})
		}
		done := entry.done
		cache.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-done:
		}
		cache.mu.Lock()
		clean := entry.clean && entry.digest == key
		cache.mu.Unlock()
		if err := ctx.Err(); clean || err != nil {
			return nil, err
		}
		return infer()
	}
	if entry.clean && entry.digest == key {
		cache.mu.Unlock()
		return nil, ctx.Err()
	}
	*entry = slot{digest: key, busy: true}
	cache.mu.Unlock()

	clean := false
	defer func() {
		cache.mu.Lock()
		if entry.done != nil {
			close(entry.done)
		}
		*entry = slot{}
		if clean {
			*entry = slot{digest: key, clean: true}
		}
		cache.mu.Unlock()
	}()
	findings, err := infer()
	if err == nil && len(findings) == 0 {
		err = ctx.Err()
		clean = err == nil
	}
	return findings, err
}
