// SPDX-License-Identifier: Apache-2.0

// Package zipcrypto writes a single-file ZIP archive encrypted with the
// traditional PKWARE ("ZipCrypto") scheme: the "infected"-password zip
// malware repositories hand out. The encryption is weak by design; its job
// is to keep endpoint protection from quarantining (or a click from
// running) a sample, not secrecy.
package zipcrypto

import (
	"archive/zip"
	"crypto/rand"
	"hash/crc32"
	"io"
	"os"
	"time"
)

// DefaultPassword is the customary password for malware archives.
const DefaultPassword = "infected"

type keys struct{ k0, k1, k2 uint32 }

func newKeys(password string) *keys {
	k := &keys{0x12345678, 0x23456789, 0x34567890}
	for i := 0; i < len(password); i++ {
		k.update(password[i])
	}
	return k
}

func crcByte(crc uint32, b byte) uint32 {
	return (crc >> 8) ^ crc32.IEEETable[byte(crc)^b]
}

func (k *keys) update(b byte) {
	k.k0 = crcByte(k.k0, b)
	k.k1 = (k.k1+(k.k0&0xff))*134775813 + 1
	k.k2 = crcByte(k.k2, byte(k.k1>>24))
}

func (k *keys) stream() byte {
	t := (k.k2 | 2) & 0xffff
	return byte((t * (t ^ 1)) >> 8)
}

func (k *keys) encrypt(dst, src []byte) {
	for i, p := range src {
		dst[i] = p ^ k.stream()
		k.update(p)
	}
}

// WriteFile writes a zip holding src (stored, not compressed) as name,
// encrypted with password. src is read twice: once for its CRC-32 (which
// the encryption header carries), once for the data.
func WriteFile(w io.Writer, name string, src io.ReadSeeker, password string, modified time.Time) error {
	h := crc32.NewIEEE()
	size, err := io.Copy(h, src)
	if err != nil {
		return err
	}
	if _, err := src.Seek(0, io.SeekStart); err != nil {
		return err
	}
	crc := h.Sum32()

	zw := zip.NewWriter(w)
	fh := &zip.FileHeader{
		Name:               name,
		Method:             zip.Store,
		Flags:              0x1, // encrypted; no data descriptor
		CRC32:              crc,
		CompressedSize64:   uint64(size) + 12,
		UncompressedSize64: uint64(size),
		Modified:           modified,
	}
	fh.SetMode(0o600)
	out, err := zw.CreateRaw(fh)
	if err != nil {
		return err
	}
	k := newKeys(password)
	var hdr [12]byte
	if _, err := rand.Read(hdr[:11]); err != nil {
		return err
	}
	hdr[11] = byte(crc >> 24) // the check byte, without a data descriptor
	k.encrypt(hdr[:], hdr[:])
	if _, err := out.Write(hdr[:]); err != nil {
		return err
	}
	buf := make([]byte, 64<<10)
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			k.encrypt(buf[:n], buf[:n])
			if _, err := out.Write(buf[:n]); err != nil {
				return err
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return rerr
		}
	}
	return zw.Close()
}

// Decrypt reads back the single entry of a zip WriteFile made (for tests
// and for checking an archive): it returns the plaintext.
func Decrypt(path, password string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	zr, err := zip.NewReader(f, st.Size())
	if err != nil {
		return nil, err
	}
	if len(zr.File) != 1 {
		return nil, io.ErrUnexpectedEOF
	}
	rc, err := zr.File[0].OpenRaw()
	if err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(rc)
	if err != nil {
		return nil, err
	}
	if len(raw) < 12 {
		return nil, io.ErrUnexpectedEOF
	}
	k := newKeys(password)
	out := make([]byte, len(raw))
	for i, c := range raw {
		p := c ^ k.stream()
		k.update(p)
		out[i] = p
	}
	if out[11] != byte(zr.File[0].CRC32>>24) {
		return nil, ErrPassword
	}
	plain := out[12:]
	if crc32.ChecksumIEEE(plain) != zr.File[0].CRC32 {
		return nil, ErrPassword
	}
	return plain, nil
}

// ErrPassword is a wrong password (or a damaged archive).
var ErrPassword = errorString("zipcrypto: wrong password or damaged archive")

type errorString string

func (e errorString) Error() string { return string(e) }
