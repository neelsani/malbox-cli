// SPDX-License-Identifier: Apache-2.0

package zipcrypto

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestRoundTrip(t *testing.T) {
	data := bytes.Repeat([]byte("MZ\x90\x00 not really a PE "), 5000)
	path := filepath.Join(t.TempDir(), "s.zip")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(f, "abc.bin", bytes.NewReader(data), DefaultPassword, time.Unix(1700000000, 0)); err != nil {
		t.Fatal(err)
	}
	f.Close()
	got, err := Decrypt(path, DefaultPassword)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatal("round trip changed the data")
	}
	if _, err := Decrypt(path, "wrong"); err == nil {
		t.Fatal("a wrong password decrypted")
	}
	raw, _ := os.ReadFile(path)
	if bytes.Contains(raw, []byte("not really a PE")) {
		t.Fatal("plaintext is visible in the archive")
	}

	// An independent implementation agrees, when one is installed.
	unzip, err := exec.LookPath("unzip")
	if err != nil {
		t.Skip("unzip not installed")
	}
	out, err := exec.Command(unzip, "-P", DefaultPassword, "-p", path, "abc.bin").Output()
	if err != nil {
		t.Fatalf("unzip: %v", err)
	}
	if !bytes.Equal(out, data) {
		t.Fatal("unzip read different bytes")
	}
}
