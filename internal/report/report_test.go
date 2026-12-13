// SPDX-License-Identifier: Apache-2.0

package report

import (
	"testing"

	"git.neels.dev/neelsani/malbox-cli/internal/api"
)

func TestSafeEscapesTerminalControls(t *testing.T) {
	for in, want := range map[string]string{
		"plain.exe":            "plain.exe",
		"\x1b]52;c;AAAA\x07x":  `\u001b]52;c;AAAA\u0007x`,
		"invoice\u202efdp.exe": `invoice\u202efdp.exe`,
		"a\nb":                 `a\u000ab`,
	} {
		if got := Safe(in); got != want {
			t.Errorf("Safe(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCSVCellNeutralisesFormulas(t *testing.T) {
	for in, want := range map[string]string{"=1+1": "'=1+1", "@SUM(A1)": "'@SUM(A1)", "-x": "'-x", "evil.com": "evil.com"} {
		if got := CSVCell(in); got != want {
			t.Errorf("CSVCell(%q) = %q", in, got)
		}
	}
}

func TestBackground(t *testing.T) {
	ev := func(kind string, f map[string]any) api.Event { return api.Event{Kind: kind, Fields: f} }
	if !Background(ev("net.dns", map[string]any{"qname": "ctldl.windowsupdate.com"}), nil) {
		t.Error("windows update not background")
	}
	if Background(ev("net.dns", map[string]any{"qname": "c2.evil.example"}), nil) {
		t.Error("c2 hidden")
	}
	s := NewScope()
	s.Add(ev("proc.start", map[string]any{"pid": float64(10), "image": "a.exe"}))
	s.Add(ev("proc.start", map[string]any{"pid": float64(11), "image": "svchost.exe", "scope": false}))
	if Background(ev("file.write", map[string]any{"pid": float64(10)}), s) || !Background(ev("file.write", map[string]any{"pid": float64(11)}), s) {
		t.Error("process scope ignored")
	}
}
