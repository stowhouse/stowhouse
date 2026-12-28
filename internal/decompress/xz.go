package decompress

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

// maxXZIndex bounds an xz index, read from the end of the file.
const maxXZIndex = 1 << 20

// CheckXZ reads the xz file open returns twice without decompressing it:
// once for the index at its end, which locates every block, then walking
// every block. Each block header must declare a filter chain ending in
// LZMA2 with a dictionary no larger than MaxWindow (ErrWindow otherwise),
// and the block's LZMA2 chunk headers must end it exactly where the index
// says. The xz decoder allocates the dictionary a block header declares
// (up to 4 GiB) before decoding the block and ends the block at the same
// chunk, so decoding a file that passes reads only the headers checked
// here. Only a single stream without stream padding is accepted, as
// createrepo and dpkg-deb write. Refusals wrap ErrMalformed or ErrWindow.
func CheckXZ(open func() (io.ReadCloser, error)) error {
	tail, total, err := readTail(open, maxXZIndex+12)
	if err != nil {
		return err
	}
	if total < 24 || !bytes.Equal(tail[len(tail)-2:], []byte("YZ")) {
		return xzErr("no stream footer")
	}
	checkSize := int64(0)
	if t := tail[len(tail)-3] & 0x0f; t != 0 {
		checkSize = 4 << ((t - 1) / 3)
	}
	indexSize := (int64(binary.LittleEndian.Uint32(tail[len(tail)-8:])) + 1) * 4
	if indexSize+12 > int64(len(tail)) {
		return xzErr(fmt.Sprintf("index larger than %d bytes", maxXZIndex))
	}
	index := tail[int64(len(tail))-12-indexSize : len(tail)-12]
	blocks, end, err := xzBlocks(index)
	if err != nil {
		return err
	}
	if end+indexSize+12 != total {
		return xzErr("not a single stream without padding")
	}
	rc, err := open()
	if err != nil {
		return err
	}
	defer rc.Close()
	br := bufio.NewReader(rc)
	var at, limit int64
	for i, b := range blocks {
		if _, err := io.CopyN(io.Discard, br, b.offset-at); err != nil {
			return xzErr(err.Error())
		}
		h, dict, err := checkBlockHeader(br)
		if err != nil {
			return err
		}
		if i == 0 {
			limit = max(LargeWindow, dict)
		} else if dict > limit {
			return fmt.Errorf("%w: xz: a later block has an LZMA2 dictionary larger than %d MiB", ErrWindow, limit>>20)
		}
		c, err := walkLZMA2(br)
		if err != nil {
			return err
		}
		if h+c+checkSize != b.unpadded {
			return xzErr("a block does not end where the index says")
		}
		at = b.offset + h + c
	}
	return nil
}

// NewXZReader returns a reader of the decompressed content of the xz file
// r, which CheckXZ has passed. A first block whose LZMA2 dictionary is larger
// than LargeWindow waits for a share of the memory budget (SetBudget) first,
// and holds it until the reader is closed or Read returns an error, io.EOF
// included. Later blocks are capped at max(LargeWindow, firstDict) so a
// multi-block stream cannot bypass the memory budget. The caller must Close
// the reader.
func NewXZReader(r io.Reader) (io.ReadCloser, error) {
	br := bufio.NewReader(r)
	var s *slot
	limit := int64(LargeWindow)
	// The stream header is 12 bytes, then the first block header.
	if head, _ := br.Peek(13); len(head) == 13 && bytes.HasPrefix(head, []byte("\xfd7zXZ\x00")) {
		hdr, _ := br.Peek(12 + (int(head[12])+1)*4)
		_, dict, err := checkBlockHeader(bytes.NewReader(hdr[12:]))
		if errors.Is(err, ErrWindow) {
			return nil, err
		}
		if err == nil {
			limit = max(LargeWindow, dict)
			s = acquire(dict)
		}
	}
	zr, err := xz.ReaderConfig{DictCap: int(limit), SingleStream: true}.NewReader(br)
	if err != nil {
		s.release()
		return nil, fmt.Errorf("%w: xz: %w", ErrMalformed, err)
	}
	return &xzReader{r: zr, slot: s}, nil
}

type xzReader struct {
	r    io.Reader
	slot *slot
}

func (x *xzReader) Read(p []byte) (int, error) {
	n, err := x.r.Read(p)
	if err != nil {
		x.slot.release()
		var dictErr *lzma.ErrDictSize
		if errors.As(err, &dictErr) {
			err = fmt.Errorf("%w: xz: %w", ErrWindow, err)
		}
	}
	return n, err
}

// Close gives back the reader's share of the memory budget. It is safe to
// call more than once.
func (x *xzReader) Close() error {
	x.slot.release()
	return nil
}

func xzErr(what string) error { return fmt.Errorf("%w: xz: %s", ErrMalformed, what) }

// readTail reads all of open's content and returns its last n bytes and
// its size.
func readTail(open func() (io.ReadCloser, error), n int) ([]byte, int64, error) {
	rc, err := open()
	if err != nil {
		return nil, 0, err
	}
	defer rc.Close()
	var tail []byte
	var total int64
	buf := make([]byte, 32<<10)
	for {
		k, err := rc.Read(buf)
		total += int64(k)
		tail = append(tail, buf[:k]...)
		if len(tail) > 2*n {
			tail = append([]byte(nil), tail[len(tail)-n:]...)
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, 0, err
		}
	}
	if len(tail) > n {
		tail = tail[len(tail)-n:]
	}
	return tail, total, nil
}

// xzBlock is one index record: where its block starts in the file and its
// unpadded size (header, compressed data and check).
type xzBlock struct{ offset, unpadded int64 }

// xzBlocks parses an xz index and returns its blocks and the offset where
// the index starts.
func xzBlocks(index []byte) ([]xzBlock, int64, error) {
	bad := xzErr("bad index")
	if len(index) == 0 || index[0] != 0 {
		return nil, 0, bad
	}
	r := bytes.NewReader(index[1:])
	count, err := binary.ReadUvarint(r)
	if err != nil || count > uint64(len(index)) {
		return nil, 0, bad
	}
	blocks := make([]xzBlock, 0, count)
	off := int64(12)
	for range count {
		unpadded, err1 := binary.ReadUvarint(r)
		_, err2 := binary.ReadUvarint(r)
		if err1 != nil || err2 != nil || unpadded == 0 || unpadded > 1<<62 {
			return nil, 0, bad
		}
		blocks = append(blocks, xzBlock{off, int64(unpadded)})
		off += (int64(unpadded) + 3) &^ 3
	}
	return blocks, off, nil
}

// checkBlockHeader reads one block header from r, refusing a filter chain
// that does not end in LZMA2 or an LZMA2 dictionary larger than
// MaxWindow, and returns the header's length and that dictionary's size.
func checkBlockHeader(r io.Reader) (hdrLen, dict int64, err error) {
	bad := func(what string) error { return xzErr("block header " + what) }
	var first [1]byte
	if _, err := io.ReadFull(r, first[:]); err != nil || first[0] == 0 {
		return 0, 0, bad("missing")
	}
	hdr := make([]byte, (int(first[0])+1)*4-1)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return 0, 0, bad("truncated")
	}
	br := bytes.NewReader(hdr[:len(hdr)-4]) // the CRC32 is the decoder's to check
	flags, _ := br.ReadByte()
	if flags&0x40 != 0 {
		if _, err := binary.ReadUvarint(br); err != nil {
			return 0, 0, bad("compressed size")
		}
	}
	if flags&0x80 != 0 {
		if _, err := binary.ReadUvarint(br); err != nil {
			return 0, 0, bad("uncompressed size")
		}
	}
	var id uint64
	for range int(flags&3) + 1 {
		var err1, err2 error
		id, err1 = binary.ReadUvarint(br)
		size, err2 := binary.ReadUvarint(br)
		if err1 != nil || err2 != nil || size > maxXZIndex || int(size) > br.Len() {
			return 0, 0, bad("filter flags")
		}
		props := make([]byte, size)
		_, _ = io.ReadFull(br, props)
		if id != 0x21 {
			continue
		}
		// The decoder takes the whole byte as the dictionary code, so a
		// reserved bit set is a refusal here too, not masked off.
		if size != 1 || props[0] > 40 {
			return 0, 0, bad("LZMA2 properties")
		}
		d := props[0]
		if d == 40 || int64(2|d&1)<<(d/2+11) > MaxWindow {
			return 0, 0, fmt.Errorf("%w: xz: an LZMA2 dictionary larger than %d MiB", ErrWindow, MaxWindow>>20)
		}
		dict = int64(2|d&1) << (d/2 + 11)
	}
	if id != 0x21 {
		return 0, 0, bad("filter chain does not end in LZMA2")
	}
	return int64(len(hdr)) + 1, dict, nil
}

// walkLZMA2 reads the LZMA2 chunks of one block from r, by their headers
// alone, through the end-of-data marker, and returns their length.
func walkLZMA2(r *bufio.Reader) (int64, error) {
	var n int64
	for {
		c, err := r.ReadByte()
		if err != nil {
			return 0, xzErr("LZMA2 data truncated")
		}
		var hdr int
		switch {
		case c == 0:
			return n + 1, nil
		case c == 1 || c == 2:
			hdr = 2
		case c >= 0x80 && c>>5&3 >= 2:
			hdr = 5
		case c >= 0x80:
			hdr = 4
		default:
			return 0, xzErr("bad LZMA2 chunk")
		}
		var b [5]byte
		if _, err := io.ReadFull(r, b[:hdr]); err != nil {
			return 0, xzErr("LZMA2 chunk header truncated")
		}
		size := int64(binary.BigEndian.Uint16(b[:2])) + 1
		if c >= 0x80 {
			size = int64(binary.BigEndian.Uint16(b[2:4])) + 1
		}
		if _, err := io.CopyN(io.Discard, r, size); err != nil {
			return 0, xzErr("LZMA2 chunk truncated")
		}
		n += 1 + int64(hdr) + size
	}
}
