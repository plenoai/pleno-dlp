package sequence

import (
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"io"
	"math/bits"
)

const (
	compressedMagic = "PLNC\x01\x04"
	cellCount       = rowCount * tagCount
	maskBytes       = (cellCount + 7) / 8
	maxArchiveBytes = ModelBytes + maskBytes + 65536
)

func (model *Model) MarshalCompressed() ([]byte, error) {
	raw, err := model.MarshalBinary()
	if err != nil {
		return nil, err
	}
	mask := make([]byte, maskBytes)
	low := make([]byte, 0, cellCount)
	high := make([]byte, 0, cellCount)
	for tag := range tagCount {
		for key := range rowCount {
			weight := model.weights[key][tag]
			if weight == 0 {
				continue
			}
			cell := key*tagCount + tag
			mask[cell/8] |= 1 << (cell % 8)
			value := uint16(weight<<1 ^ weight>>15)
			low = append(low, byte(value))
			high = append(high, byte(value>>8))
		}
	}
	var archive bytes.Buffer
	archive.WriteString(compressedMagic)
	writer, err := flate.NewWriter(&archive, flate.BestCompression)
	if err != nil {
		return nil, err
	}
	for _, part := range [][]byte{raw[:len(magic)], mask, low, high, raw[ModelBytes-sha256.Size:]} {
		if _, err := writer.Write(part); err != nil {
			return nil, err
		}
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	if archive.Len()+sha256.Size > maxArchiveBytes {
		return nil, ErrModel
	}
	digest := sha256.Sum256(archive.Bytes())
	return append(archive.Bytes(), digest[:]...), nil
}

func loadCompressed(reader io.Reader) (*Model, error) {
	archive, err := io.ReadAll(io.LimitReader(reader, int64(maxArchiveBytes)+1))
	end := len(archive) - sha256.Size
	if err != nil || len(archive) > maxArchiveBytes || end <= len(compressedMagic) {
		return nil, ErrModel
	}
	if sha256.Sum256(archive[:end]) != [sha256.Size]byte(archive[end:]) {
		return nil, ErrModel
	}
	stream := bytes.NewReader(archive[len(compressedMagic):end])
	inflater := flate.NewReader(stream)
	defer inflater.Close()
	var header [len(magic) + maskBytes]byte
	if _, err := io.ReadFull(inflater, header[:]); err != nil || string(header[:len(magic)]) != magic {
		return nil, ErrModel
	}
	mask := header[len(magic):]
	count := 0
	for _, block := range mask {
		count += bits.OnesCount8(block)
	}
	if count > cellCount {
		return nil, ErrModel
	}
	planes := make([]byte, 2*count+sha256.Size)
	if _, err := io.ReadFull(inflater, planes); err != nil || !atEOF(inflater) || stream.Len() != 0 {
		return nil, ErrModel
	}
	model := &Model{weights: make([]row[int16], rowCount)}
	position := 0
	for tag := range tagCount {
		for key := range rowCount {
			cell := key*tagCount + tag
			if mask[cell/8]&(1<<(cell%8)) == 0 {
				continue
			}
			value := uint16(planes[position]) | uint16(planes[count+position])<<8
			if value == 0 {
				return nil, ErrModel
			}
			model.weights[key][tag] = int16(value>>1 ^ -(value & 1))
			position++
		}
	}
	if position != count {
		return nil, ErrModel
	}
	raw, err := model.MarshalBinary()
	if err != nil || !bytes.Equal(raw[ModelBytes-sha256.Size:], planes[2*count:]) {
		return nil, ErrModel
	}
	return model, nil
}
