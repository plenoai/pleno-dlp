package sequence

import (
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"errors"
	"testing"
)

func sealArchive(body []byte) []byte {
	digest := sha256.Sum256(body)
	return append(bytes.Clone(body), digest[:]...)
}

func archiveFixture(test *testing.T, payload []byte) []byte {
	test.Helper()
	var archive bytes.Buffer
	archive.WriteString("PLNC\x01\x04")
	writer, err := flate.NewWriter(&archive, flate.BestSpeed)
	if err != nil {
		test.Fatal(err)
	}
	if _, err := writer.Write(payload); err != nil {
		test.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		test.Fatal(err)
	}
	return sealArchive(archive.Bytes())
}

func TestCompressedRoundTrip(test *testing.T) {
	model := &Model{weights: make([]row[int16], rowCount)}
	model.weights[0][1] = -32768
	model.weights[1][0] = 32767
	model.weights[1][1] = -1
	model.weights[endRow][tagCount-1] = 128
	raw, err := model.MarshalBinary()
	if err != nil {
		test.Fatal(err)
	}
	archive, err := model.MarshalCompressed()
	if err != nil || len(archive) >= len(raw) || !bytes.HasPrefix(archive, []byte("PLNC\x01\x04")) {
		test.Fatalf("invalid compressed model (%d bytes): %v", len(archive), err)
	}
	fixture := make([]byte, len(magic)+maskBytes)
	copy(fixture, magic)
	fixture[len(magic)], fixture[len(magic)+1], fixture[len(fixture)-1] = 2, 24, 64
	fixture = append(fixture, 0xfe, 0xff, 1, 0, 0xff, 0xff, 0, 1)
	fixture = append(fixture, raw[ModelBytes-sha256.Size:]...)
	for _, input := range [][]byte{archive, archiveFixture(test, fixture)} {
		loaded, err := Load(bytes.NewReader(input))
		if err != nil {
			test.Fatal(err)
		}
		restored, err := loaded.MarshalBinary()
		if err != nil || !bytes.Equal(raw, restored) {
			test.Fatalf("PLNER bytes changed: %v", err)
		}
	}
}

func TestCompressedLimits(test *testing.T) {
	model := &Model{weights: make([]row[int16], rowCount)}
	for key := range model.weights {
		for tag := range tagCount {
			model.weights[key][tag] = int16((key*tagCount+tag)%65535 + 1)
		}
	}
	archive, err := model.MarshalCompressed()
	if err != nil {
		test.Fatal(err)
	}
	if _, err := Load(bytes.NewReader(archive)); err != nil {
		test.Fatalf("rejected full planes: %v", err)
	}
	oversize := make([]byte, maxArchiveBytes+100)
	copy(oversize, compressedMagic)
	reader := bytes.NewReader(oversize)
	if _, err := Load(reader); !errors.Is(err, ErrModel) || reader.Len() != 99 {
		test.Fatal("did not enforce archive limit with one-byte probe")
	}
	if _, err := new(Model).MarshalCompressed(); !errors.Is(err, ErrModel) {
		test.Fatal("compressed an uninitialized model")
	}
}

func TestCompressedCorruption(test *testing.T) {
	model := &Model{weights: make([]row[int16], rowCount)}
	raw, err := model.MarshalBinary()
	if err != nil {
		test.Fatal(err)
	}
	prefix := make([]byte, len(magic)+maskBytes)
	copy(prefix, magic)
	pack := func(header []byte, planes ...byte) []byte {
		payload := append(bytes.Clone(header), planes...)
		return archiveFixture(test, append(payload, raw[ModelBytes-sha256.Size:]...))
	}
	archive := pack(prefix)
	if _, err := Load(bytes.NewReader(archive)); err != nil {
		test.Fatalf("rejected empty planes: %v", err)
	}
	body := archive[:len(archive)-sha256.Size]
	version, unknown := bytes.Clone(body), bytes.Clone(body)
	version[4], unknown[5] = 2, 3
	corrupt := bytes.Clone(archive)
	corrupt[len(compressedMagic)] ^= 1
	badMagic, marked, padding := bytes.Clone(prefix), bytes.Clone(prefix), bytes.Clone(prefix)
	badMagic[0], marked[len(magic)], padding[len(prefix)-1] = 'X', 1, 128
	for name, invalid := range map[string][]byte{
		"short archive":    archive[:10],
		"unknown version":  sealArchive(version),
		"unknown codec":    sealArchive(unknown),
		"archive digest":   corrupt,
		"archive tail":     append(bytes.Clone(archive), 0),
		"truncated stream": sealArchive(body[:len(body)-1]),
		"trailing byte":    sealArchive(append(bytes.Clone(body), 0)),
		"second stream":    sealArchive(append(bytes.Clone(body), body[len(compressedMagic):]...)),
		"inner magic":      pack(badMagic),
		"model digest":     pack(marked, 1, 0),
		"unused bit":       pack(padding, 1, 0),
		"explicit zero":    pack(marked, 0, 0),
		"missing weight":   pack(marked),
		"excess plane":     pack(prefix, 1),
		"expansion":        pack(prefix, make([]byte, payloadBytes+1)...),
	} {
		if _, err := Load(bytes.NewReader(invalid)); !errors.Is(err, ErrModel) {
			test.Errorf("accepted %s: %v", name, err)
		}
	}
}
