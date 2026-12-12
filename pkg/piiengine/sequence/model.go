package sequence

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"io"
)

const (
	magic        = "PLNER\x00\x00\x01"
	payloadBytes = 2 * tagCount * rowCount
	ModelBytes   = len(magic) + payloadBytes + sha256.Size
)

func (model *Model) MarshalBinary() ([]byte, error) {
	if model == nil || len(model.weights) != rowCount {
		return nil, ErrModel
	}
	data := make([]byte, 0, ModelBytes)
	data = append(data, magic...)
	for _, weights := range model.weights {
		for _, weight := range weights {
			data = binary.LittleEndian.AppendUint16(data, uint16(weight))
		}
	}
	digest := sha256.Sum256(data)
	return append(data, digest[:]...), nil
}

func Load(reader io.Reader) (*Model, error) {
	var header [len(magic)]byte
	if reader == nil {
		return nil, ErrModel
	}
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return nil, ErrModel
	}
	if string(header[:len(compressedMagic)]) == compressedMagic {
		return loadCompressed(io.MultiReader(bytes.NewReader(header[:]), reader))
	}
	if string(header[:]) != magic {
		return nil, ErrModel
	}
	digest := sha256.New()
	digest.Write(header[:])
	stream := io.TeeReader(reader, digest)
	model := &Model{weights: make([]row[int16], rowCount)}
	const blockRows = 1024
	var buffer [blockRows * tagCount * 2]byte
	for first := 0; first < rowCount; first += blockRows {
		block := model.weights[first:min(first+blockRows, rowCount)]
		if _, err := io.ReadFull(stream, buffer[:len(block)*tagCount*2]); err != nil {
			return nil, ErrModel
		}
		pos := 0
		for index := range block {
			for tag := range tagCount {
				block[index][tag] = int16(binary.LittleEndian.Uint16(buffer[pos:]))
				pos += 2
			}
		}
	}
	var expected [sha256.Size]byte
	if _, err := io.ReadFull(reader, expected[:]); err != nil || expected != [sha256.Size]byte(digest.Sum(nil)) {
		return nil, ErrModel
	}
	if !atEOF(reader) {
		return nil, ErrModel
	}
	return model, nil
}

func atEOF(reader io.Reader) bool {
	var extra [1]byte
	_, err := io.ReadFull(reader, extra[:])
	return err == io.EOF
}
