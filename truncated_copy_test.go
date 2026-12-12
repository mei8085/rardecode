package rardecode

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// This file builds minimal RAR 5.0 archives holding a single STORED member
// so tests can control the sizes declared in block headers independently of
// the bytes actually present. That lets the tests reproduce members whose
// data was cut short, both within a volume and across volumes.

const (
	trArc  = 1
	trFile = 2
	trEnd  = 5

	trHasData  = 0x0002
	trNotFirst = 0x0008
	trNotLast  = 0x0010

	trArcMulti = 0x0001
	trArcVolNo = 0x0002

	trFileHasCRC = 0x0004
)

var trSig = []byte("Rar!\x1a\x07\x01\x00")

func trUvarint(v uint64) []byte {
	var b []byte
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}

func trFileHdr(name string, unpacked uint64, crc uint32) []byte {
	var d []byte
	d = append(d, trUvarint(trFileHasCRC)...) // file flags
	d = append(d, trUvarint(unpacked)...)     // unpacked size
	d = append(d, trUvarint(0)...)            // attributes
	crcOff := len(d)
	d = append(d, 0, 0, 0, 0)      // CRC32 written below
	d = append(d, trUvarint(0)...) // compression info, method 0 == stored
	d = append(d, trUvarint(0)...) // host os == windows
	d = append(d, trUvarint(uint64(len(name)))...)
	d = append(d, name...)
	binary.LittleEndian.PutUint32(d[crcOff:], crc)
	return d
}

// trBlock emits a block header and its data. declared is written as the
// block data size, which may be larger than len(data) to simulate missing
// bytes.
func trBlock(htype, flags uint64, hdr, data []byte, declared int) []byte {
	var body []byte
	body = append(body, trUvarint(htype)...)
	body = append(body, trUvarint(flags)...)
	if flags&trHasData != 0 {
		body = append(body, trUvarint(uint64(declared))...)
	}
	body = append(body, hdr...)

	var all []byte
	all = append(all, trUvarint(uint64(len(body)))...)
	all = append(all, body...)
	out := make([]byte, 4, 4+len(all)+len(data))
	binary.LittleEndian.PutUint32(out, crc32.ChecksumIEEE(all))
	out = append(out, all...)
	return append(out, data...)
}

func trArcHdr(volnum int) []byte {
	var d []byte
	flags := uint64(trArcMulti)
	if volnum >= 0 {
		flags |= trArcVolNo
	}
	d = append(d, trUvarint(flags)...)
	if volnum >= 0 {
		d = append(d, trUvarint(uint64(volnum))...)
	}
	return trBlock(trArc, trHasData, d, nil, len(d))
}

func trEndHdr(notLast bool) []byte {
	v := uint64(0)
	if notLast {
		v = 1
	}
	d := trUvarint(v)
	return trBlock(trEnd, trHasData, d, nil, len(d))
}

func trFileBlock(name string, full []byte, unpacked uint64, data []byte, packed int, flags uint64) []byte {
	hdr := trFileHdr(name, unpacked, crc32.ChecksumIEEE(full))
	return trBlock(trFile, flags|trHasData, hdr, data, packed)
}

// trVolume assembles one volume from its file blocks and end marker.
func trVolume(volnum int, fileBlks []byte, notLast bool) []byte {
	out := append([]byte(nil), trSig...)
	out = append(out, trArcHdr(volnum)...)
	out = append(out, fileBlks...)
	return append(out, trEndHdr(notLast)...)
}

// trCutVolume assembles a volume whose last block claims more data than the
// volume contains, so it ends inside the block's declared data region.
func trCutVolume(volnum int, fileBlks []byte) []byte {
	out := append([]byte(nil), trSig...)
	out = append(out, trArcHdr(volnum)...)
	return append(out, fileBlks...)
}

// trSingle builds a one-volume archive. present holds the bytes actually
// written; packed is the size declared in the file block header.
func trSingle(name string, full, present []byte, unpacked, packed uint64) []byte {
	blk := trFileBlock(name, full, unpacked, present, int(packed), 0)
	return trVolume(-1, blk, false)
}

// trPart builds one volume of a member split across volumes. partLen is the
// packed size declared for this block; present may be shorter.
func trPart(name string, full []byte, unpacked uint64, partLen int, present []byte, first, last bool, volnum int) []byte {
	flags := uint64(0)
	if !first {
		flags |= trNotFirst
	}
	if !last {
		flags |= trNotLast
	}
	blk := trFileBlock(name, full, unpacked, present, partLen, flags)
	return trVolume(volnum, blk, !last)
}

func trWriteVolumes(t *testing.T, tag string, vols [][]byte) string {
	t.Helper()
	dir := t.TempDir()
	var first string
	for i, v := range vols {
		name := filepath.Join(dir, tag+".part"+trNum(i)+".rar")
		if err := os.WriteFile(name, v, 0o644); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = name
		}
	}
	return first
}

func trNum(i int) string { return string(rune('1' + i)) }

func trTestData(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*31 + 7)
	}
	return b
}

// trWant describes the expected result of consuming the first member.
type trWant struct {
	size  int64 // exact bytes expected, or -1 to skip the check
	limit int64 // bytes must be <= limit when size is -1
	err   func(error) bool
}

func trIsUnexpectedEOF(err error) bool { return errors.Is(err, io.ErrUnexpectedEOF) }
func trIsShortFile(err error) bool     { return errors.Is(err, ErrShortFile) }
func trIsClean(err error) bool         { return err == nil || err == io.EOF }

// trCheck runs copy, chunked read and byte read against the first member of
// an archive and verifies each mode reports want. The bytes written are
// compared with prefix, the first len(prefix) bytes that should be delivered.
func trCheck(t *testing.T, path string, opts []Option, want trWant, prefix []byte) {
	t.Helper()
	cases := []struct {
		name string
		run  func(*Reader, io.Writer) (int64, error)
	}{
		{"copy", func(r *Reader, w io.Writer) (int64, error) {
			return io.Copy(w, r)
		}},
		{"read", func(r *Reader, w io.Writer) (int64, error) {
			buf := make([]byte, 1000)
			var tot int64
			for {
				n, err := r.Read(buf)
				_, _ = w.Write(buf[:n])
				tot += int64(n)
				if err != nil {
					return tot, err
				}
			}
		}},
		{"ReadByte", func(r *Reader, w io.Writer) (int64, error) {
			var tot int64
			buf := make([]byte, 1)
			for {
				b, err := r.ReadByte()
				if err != nil {
					return tot, err
				}
				buf[0] = b
				_, _ = w.Write(buf)
				tot++
			}
		}},
	}
	for _, c := range cases {
		rc, err := OpenReader(path, opts...)
		if err != nil {
			t.Fatalf("%s: open: %v", c.name, err)
		}
		if _, err := rc.Next(); err != nil {
			rc.Close()
			t.Fatalf("%s: next: %v", c.name, err)
		}
		var out bytes.Buffer
		n, err := c.run(&rc.Reader, &out)
		rc.Close()
		if want.size >= 0 && n != want.size {
			t.Errorf("%s: got %d bytes, want %d", c.name, n, want.size)
		}
		if want.size < 0 && n > want.limit {
			t.Errorf("%s: got %d bytes, want at most %d", c.name, n, want.limit)
		}
		if !want.err(err) {
			t.Errorf("%s: got error %v, want another", c.name, err)
		}
		if n > int64(len(prefix)) {
			t.Errorf("%s: delivered %d bytes, more than the member's %d", c.name, n, len(prefix))
		} else if !bytes.Equal(out.Bytes(), prefix[:n]) {
			t.Errorf("%s: delivered bytes differ from the member data", c.name)
		}
	}
}

func TestTruncatedStoredMember(t *testing.T) {
	data := trTestData(1 << 20)
	size := uint64(len(data))
	optSets := map[string][]Option{
		"check":     nil,
		"skipCheck": {SkipCheck},
	}

	// A member whose declared packed size exceeds the bytes present in the
	// volume must report truncation. This applies whether or not the file
	// checksum is verified and via every read path.
	t.Run("physical", func(t *testing.T) {
		path := trWriteVolumes(t, "physical", [][]byte{
			// the block declares the full packed size but the volume ends
			// partway through the member's data.
			trCutVolume(-1, trFileBlock("a.bin", data, size, data[:len(data)-5000], len(data), 0)),
		})
		for name, opts := range optSets {
			t.Run(name, func(t *testing.T) {
				trCheck(t, path, opts, trWant{-1, int64(size), trIsUnexpectedEOF}, data)
			})
		}
	})

	// All packed data is present but the header declares more unpacked data
	// than the member can provide. That is truncation too, not a clean end.
	t.Run("short-unpacked", func(t *testing.T) {
		path := trWriteVolumes(t, "unpacked", [][]byte{
			trSingle("a.bin", data, data, size+5000, size),
		})
		for name, opts := range optSets {
			t.Run(name, func(t *testing.T) {
				trCheck(t, path, opts, trWant{int64(size), int64(size + 5000), trIsShortFile}, data)
			})
		}
	})

	// A member split across volumes must copy all of its bytes with no
	// error, and with an exact byte count.
	t.Run("multi-volume-complete", func(t *testing.T) {
		third := len(data) / 3
		path := trWriteVolumes(t, "mv", [][]byte{
			trPart("a.bin", data, size, third, data[:third], true, false, 0),
			trPart("a.bin", data, size, third, data[third:2*third], false, false, 1),
			trPart("a.bin", data, size, len(data)-2*third, data[2*third:], false, true, 2),
		})
		for name, opts := range optSets {
			t.Run(name, func(t *testing.T) {
				trCheck(t, path, opts, trWant{int64(size), 0, trIsClean}, data)
			})
		}
	})

	// The final volume of a split member is cut short. The missing bytes
	// must not be filled in from anywhere else and must be reported.
	t.Run("multi-volume-truncated", func(t *testing.T) {
		third := len(data) / 3
		path := trWriteVolumes(t, "mvt", [][]byte{
			trPart("a.bin", data, size, third, data[:third], true, false, 0),
			trPart("a.bin", data, size, third, data[third:2*third], false, false, 1),
			// the final block declares its full part but the volume ends
			// partway through the declared data.
			trCutVolume(2, trFileBlock("a.bin", data, size, data[2*third:2*third+1000], len(data)-2*third, trNotFirst)),
		})
		for name, opts := range optSets {
			t.Run(name, func(t *testing.T) {
				trCheck(t, path, opts, trWant{-1, int64(size), trIsUnexpectedEOF}, data)
			})
		}
	})

	// Equality of matching bytes across members is not enough to prove the
	// copy is complete: the final part of a.bin is missing data, yet the
	// next volume starts a b.bin member whose contents are byte-identical to
	// a.bin. A copy that ran on into that member would emit every expected
	// byte and report success; it must instead report truncation.
	t.Run("multi-volume-no-borrow", func(t *testing.T) {
		third := len(data) / 3
		path := trWriteVolumes(t, "mvb", [][]byte{
			trPart("a.bin", data, size, third, data[:third], true, false, 0),
			trCutVolume(1, trFileBlock("a.bin", data, size, data[third:len(data)-3000], len(data)-third, trNotFirst)),
			trVolume(-1, trFileBlock("b.bin", data, size, data, len(data), 0), false),
		})
		for name, opts := range optSets {
			t.Run(name, func(t *testing.T) {
				trCheck(t, path, opts, trWant{-1, int64(size), trIsUnexpectedEOF}, data)
			})
		}
	})
}

func TestCompleteStoredMemberCopy(t *testing.T) {
	data := trTestData(1 << 20)
	size := uint64(len(data))
	path := trWriteVolumes(t, "complete", [][]byte{
		trSingle("a.bin", data, data, size, size),
	})
	for _, opts := range [][]Option{nil, {SkipCheck}} {
		trCheck(t, path, opts, trWant{int64(size), 0, trIsClean}, data)
	}
}

// A complete stored member split across three volumes must copy every byte
// of every volume in one contiguous pass. This is a throughput guard rather
// than a strict benchmark: it fails if the copy path stops batching and
// becomes dramatically slower than copying the same bytes with io.Copy.
func TestMultiVolumeStoredThroughput(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping throughput guard in short mode")
	}
	data := trTestData(64 << 20)
	size := uint64(len(data))
	third := len(data) / 3
	path := trWriteVolumes(t, "throughput", [][]byte{
		trPart("a.bin", data, size, third, data[:third], true, false, 0),
		trPart("a.bin", data, size, third, data[third:2*third], false, false, 1),
		trPart("a.bin", data, size, len(data)-2*third, data[2*third:], false, true, 2),
	})

	rc, err := OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	if _, err := rc.Next(); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	n, err := io.Copy(io.Discard, &rc.Reader)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("copy: %v", err)
	}
	if n != int64(len(data)) {
		t.Fatalf("copied %d bytes, want %d", n, len(data))
	}
	// Reject copies much slower than 50 MiB/s. That is far below any
	// realistic machine while still catching pathological regressions
	// such as per-block or per-byte syscalls.
	rate := float64(n) / elapsed.Seconds() / (1 << 20)
	if rate < 50 {
		t.Fatalf("copy throughput %.1f MiB/s is too slow", rate)
	}
	t.Logf("copy throughput %.1f MiB/s", rate)
}

// errWriter always fails, and shortWriter never accepts a full write.
type errWriter struct{ err error }

func (w errWriter) Write(p []byte) (int, error) { return 0, w.err }

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return len(p) / 2, nil }

// A writer error must be passed back to the caller unchanged and the copy
// must stop.
func TestCopyWriteErrors(t *testing.T) {
	data := trTestData(1 << 20)
	size := uint64(len(data))
	path := trWriteVolumes(t, "werr", [][]byte{
		trSingle("a.bin", data, data, size, size),
	})

	want := errors.New("test: write failed")
	rc, err := OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rc.Next(); err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(errWriter{want}, &rc.Reader)
	rc.Close()
	if !errors.Is(err, want) {
		t.Errorf("copy: got %v, want %v", err, want)
	}

	rc, err = OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rc.Next(); err != nil {
		t.Fatal(err)
	}
	// io.Copy converts a short write without an error into io.ErrShortWrite
	// and must return instead of looping forever.
	_, err = io.Copy(shortWriter{}, &rc.Reader)
	rc.Close()
	if !errors.Is(err, io.ErrShortWrite) {
		t.Errorf("copy short write: got %v, want %v", err, io.ErrShortWrite)
	}
}

// RarFS.ReadFile of a truncated member must report the error rather than
// returning a short buffer as success. The truncation may be detected while
// listing the archive or when the file is read; either is fine as long as
// it is not reported as a successful, complete read.
func TestReadFileTruncatedMember(t *testing.T) {
	data := trTestData(1 << 16)
	size := uint64(len(data))
	path := trWriteVolumes(t, "readfile", [][]byte{
		trSingle("a.bin", data, data[:len(data)-1000], size, size),
	})
	rfs, err := OpenFS(path)
	if err != nil {
		return
	}
	if _, err := rfs.ReadFile("a.bin"); err == nil {
		t.Error("ReadFile: got nil error for truncated member")
	}
}
