package rardecode

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"io"
	"io/fs"
	"testing"
)

// stubArchive is an in-memory archiveFile used to feed a decodeReader.
type stubArchive struct{ r io.Reader }

func (s *stubArchive) Read(p []byte) (int, error) { return s.r.Read(p) }
func (s *stubArchive) ReadByte() (byte, error) {
	var b [1]byte
	_, err := io.ReadFull(s.r, b[:])
	return b[0], err
}
func (s *stubArchive) WriteTo(w io.Writer) (int64, error)           { return io.Copy(w, s.r) }
func (s *stubArchive) writeToN(w io.Writer, n int64) (int64, error) { return io.CopyN(w, s.r, n) }
func (s *stubArchive) currFile() *fileBlockHeader                   { return &fileBlockHeader{} }
func (s *stubArchive) nextFile() (*fileBlockList, error)            { return nil, io.EOF }
func (s *stubArchive) newArchiveFile(b *fileBlockList) (archiveFile, error) {
	return nil, io.EOF
}
func (s *stubArchive) Stat() (fs.FileInfo, error) { return nil, nil }

var _ archiveFile = (*stubArchive)(nil)

func newStubArchive(data []byte) *stubArchive { return &stubArchive{r: bytes.NewReader(data)} }

// Helpers to build small RAR 5 archives.

func encUvarint(v uint64) []byte { return binary.AppendUvarint(nil, v) }

// rar5Block assembles a RAR 5 block with optional data.
func rar5Block(htype, flags uint64, hdata, data []byte) []byte {
	content := append(encUvarint(htype), encUvarint(flags)...)
	if flags&block5HasData != 0 {
		content = append(content, encUvarint(uint64(len(data)))...)
	}
	content = append(content, hdata...)
	// the header length covers everything after the crc, i.e. the uvarint
	// length prefix plus content.
	body := append(encUvarint(uint64(len(content))), content...)
	out := make([]byte, 4)
	binary.LittleEndian.PutUint32(out, crc32.ChecksumIEEE(body))
	out = append(out, body...)
	return append(out, data...)
}

// rar5File builds a file block. When compressed is false the data is stored
// as-is, otherwise it is treated as a compressed stream.
func rar5File(name string, solid, compressed bool, data []byte, unp int64) []byte {
	comp := uint64(0)
	if compressed {
		comp = 0x80 // method 1, algorithm 0
	}
	if solid {
		comp |= file5CompSolid
	}
	hdata := append(encUvarint(0), encUvarint(uint64(unp))...) // no file flags, unpacked size
	hdata = append(hdata, encUvarint(0)...)                    // attributes
	hdata = append(hdata, encUvarint(comp)...)
	hdata = append(hdata, encUvarint(file5HostOSUnix)...)
	hdata = append(hdata, encUvarint(uint64(len(name)))...)
	hdata = append(hdata, name...)
	return rar5Block(block5File, block5HasData, hdata, data)
}

// corruptSolidStream is a compressed stream that stops with a decode error.
var corruptSolidStream = []byte{
	0x39, 0x87, 0x1b, 0x34, 0x43, 0x2f, 0xb3, 0x2d, 0xc4, 0x55, 0x5c, 0x61,
	0x20, 0x79, 0x25, 0x30, 0x30, 0x7f, 0x21, 0xaa, 0xf3, 0x5f, 0x01, 0x21,
	0x58, 0x2a, 0x2a, 0x30, 0x30, 0x41,
}

// newSolidErrorArchive builds a solid RAR 5 archive with:
//   - bad.txt: a solid compressed member whose stream fails to decode
//   - dep.txt: the next member in the same solid chain
//   - ok.txt:  a stored member that does not depend on the chain
//   - fresh.txt: a compressed member that starts a new chain
func newSolidErrorArchive(freshStream []byte, freshUnp int64) []byte {
	var b []byte
	b = append(b, "Rar!\x1a\x07\x01\x00"...)
	b = append(b, rar5Block(block5Arc, 0, encUvarint(arc5Solid), nil)...)
	b = append(b, rar5File("bad.txt", true, true, corruptSolidStream, 36)...)
	b = append(b, rar5File("dep.txt", true, true, corruptSolidStream, 36)...)
	b = append(b, rar5File("ok.txt", false, false, []byte("standalone\n"), 11)...)
	if freshStream != nil {
		b = append(b, rar5File("fresh.txt", false, true, freshStream, freshUnp)...)
	}
	b = append(b, rar5Block(block5End, block5HasData, nil, encUvarint(0))...)
	return b
}

// TestSolidFailPropagation checks that a decode failure in a solid chain is
// reported by the failing member and by its successors, while members that
// start a new chain are still readable. Consuming a failed member again must
// not return more data or panic.
func TestSolidFailPropagation(t *testing.T) {
	r, err := NewReader(bytes.NewReader(newSolidErrorArchive(nil, 0)))
	if err != nil {
		t.Fatal(err)
	}

	// bad.txt: fails, may have produced some bytes before the error.
	h, err := r.Next()
	if err != nil {
		t.Fatal(err)
	}
	if h.Name != "bad.txt" {
		t.Fatalf("got %q, want bad.txt", h.Name)
	}
	_, firstErr := io.Copy(io.Discard, r)
	if firstErr == nil {
		t.Fatal("bad.txt: expected a decode error")
	}
	// consuming the failed member again must not yield new content or panic.
	for i := 0; i < 100; i++ {
		n, err := io.Copy(io.Discard, r)
		if n != 0 {
			t.Fatalf("bad.txt re-read %d: produced %d bytes after failure", i, n)
		}
		if err != firstErr {
			t.Fatalf("bad.txt re-read %d: error %v, want %v", i, err, firstErr)
		}
	}

	// dep.txt: the next member of the solid chain reports the same failure.
	h, err = r.Next()
	if err != nil {
		t.Fatalf("Next: %v", err)
	}
	if h.Name != "dep.txt" {
		t.Fatalf("got %q, want dep.txt", h.Name)
	}
	for i := 0; i < 100; i++ {
		n, err := io.Copy(io.Discard, r)
		if n != 0 || err != firstErr {
			t.Fatalf("dep.txt re-read %d: n=%d err=%v, want 0, %v", i, n, err, firstErr)
		}
	}

	// ok.txt does not depend on the failed dictionary and must be readable.
	h, err = r.Next()
	if err != nil {
		t.Fatalf("Next: %v", err)
	}
	if h.Name != "ok.txt" {
		t.Fatalf("got %q, want ok.txt", h.Name)
	}
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("ok.txt: %v", err)
	}
	if string(b) != "standalone\n" {
		t.Fatalf("ok.txt: got %q", b)
	}

	if _, err = r.Next(); err != io.EOF {
		t.Fatalf("expected EOF, got %v", err)
	}
}

// TestSolidFailNoRefill checks that once a solid stream fails, the decoder is
// not invoked again on subsequent reads and no window state grows. It uses a
// short invalid stream plus a hard read limit, which is the shape that made
// the pre-fix decoder retry a growing stream on every read.
func TestSolidFailNoRefill(t *testing.T) {
	dr := new(decodeReader)
	// decode the invalid stream under the same plumbing a real archive uses.
	f := newStubArchive(corruptSolidStream)
	if err := dr.init(f, decode50Ver, 0x20000, true, true, 36); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	if _, err := io.ReadAll(dr); err == nil {
		t.Fatal("expected decode error")
	}
	// The failure must be sticky: every later read returns the same error and
	// no bytes, without invoking the decoder again.
	var firstErr error
	for i := 0; i < 1000; i++ {
		n, err := dr.Read(buf)
		if n != 0 {
			t.Fatalf("read %d produced %d bytes after failure", i, n)
		}
		if err == nil {
			t.Fatalf("read %d: expected error", i)
		}
		if firstErr == nil {
			firstErr = err
		} else if err != firstErr {
			t.Fatalf("read %d: error %v, want %v", i, err, firstErr)
		}
	}
	if len(dr.outbuf) != 0 || dr.r != dr.w {
		t.Fatalf("decode state retained output: outbuf=%d r=%d w=%d", len(dr.outbuf), dr.r, dr.w)
	}
	if len(dr.fl) != 0 {
		t.Fatalf("decode state retained %d filters", len(dr.fl))
	}
}

// goodStream is a small valid RAR 5 compressed stream. Decoding it yields
// goodStreamContent.
var goodStream = []byte{
	0xc6, 0x87, 0x1b, 0x34, 0x43, 0x2f, 0xb3, 0x2d, 0xc4, 0x55, 0x5c, 0x61,
	0x20, 0x79, 0x25, 0x30, 0x30, 0x7f, 0x21, 0xaa, 0xf3, 0x5f, 0x01, 0x21,
	0x58, 0x2a, 0x2a, 0x30, 0x30, 0x41,
}

// TestIndependentCompressedAfterFailedChain checks that a compressed member
// which starts a fresh chain decodes correctly even when the previous solid
// chain failed part way through. The rar5 bit reader must not carry a block
// limit over from the failed stream.
func TestIndependentCompressedAfterFailedChain(t *testing.T) {
	// decode the good stream on its own for the expected contents
	dr := new(decodeReader)
	if err := dr.init(newStubArchive(goodStream), decode50Ver, 0x20000, true, false, 0); err != nil {
		t.Fatal(err)
	}
	want, err := io.ReadAll(dr)
	if err != nil {
		t.Fatalf("baseline decode: %v", err)
	}
	if len(want) == 0 {
		t.Fatal("baseline decode produced no data")
	}

	archive := newSolidErrorArchive(goodStream, int64(len(want)))
	r, err := NewReader(bytes.NewReader(archive))
	if err != nil {
		t.Fatal(err)
	}
	var got []byte
	var names []string
	for {
		h, err := r.Next()
		if err != nil {
			break
		}
		names = append(names, h.Name)
		if h.Name != "fresh.txt" {
			io.Copy(io.Discard, r)
			continue
		}
		got, err = io.ReadAll(r)
		if err != nil {
			t.Fatalf("fresh.txt: %v", err)
		}
	}
	if len(names) != 4 {
		t.Fatalf("visited %v, want 4 members", names)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("fresh.txt: got %d bytes, want %d", len(got), len(want))
	}
}
