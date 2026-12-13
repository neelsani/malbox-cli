// SPDX-License-Identifier: Apache-2.0

package report

import (
	"sort"
	"strings"

	"git.neels.dev/neelsani/malbox-cli/internal/api"
)

// Proc is one process the run started.
type Proc struct {
	PID      int64   `json:"pid"`
	PPID     int64   `json:"ppid,omitempty"`
	Image    string  `json:"image"`
	Cmdline  string  `json:"cmdline,omitempty"`
	InScope  bool    `json:"in_scope"`
	Exited   bool    `json:"exited,omitempty"`
	Children []*Proc `json:"children,omitempty"`
	order    int
}

// Scope tracks the processes seen so far: which are the sample's (in
// scope: the sample and what it started, the driver's "scope" flag) and
// how deep each sits in the tree. It is fed events in order, so a live
// feed can use it as it goes.
type Scope struct {
	procs map[int64]*Proc
	depth map[int64]int
	n     int
}

// NewScope is an empty process tracker.
func NewScope() *Scope {
	return &Scope{procs: map[int64]*Proc{}, depth: map[int64]int{}}
}

// Add feeds one event.
func (s *Scope) Add(e api.Event) {
	switch e.Kind {
	case "proc.start":
		pid, ok := e.Int("pid")
		if !ok {
			return
		}
		p := s.procs[pid]
		if p == nil {
			p = &Proc{PID: pid, order: s.n}
			s.n++
			s.procs[pid] = p
		}
		if img := firstNonEmpty(e.Str("image"), e.Str("path")); img != "" && (p.Image == "" || e.Str("image") != "") {
			p.Image = img
		}
		if c := e.Str("cmdline"); c != "" {
			p.Cmdline = c
		}
		if pp, ok := e.Int("ppid"); ok {
			p.PPID = pp
		}
		p.InScope = p.InScope || e.Bool("scope", true)
		d := 0
		if parent, ok := s.procs[p.PPID]; ok && parent.InScope && p.PPID != 0 && p.PPID != pid {
			d = s.depth[p.PPID] + 1
		}
		s.depth[pid] = d
	case "proc.exit":
		if pid, ok := e.Int("pid"); ok {
			if p := s.procs[pid]; p != nil {
				p.Exited = true
			}
		}
	}
}

// In reports whether pid is one of the sample's processes.
func (s *Scope) In(pid int64) bool {
	if s == nil {
		return false
	}
	p := s.procs[pid]
	return p != nil && p.InScope
}

// Depth is pid's depth in the sample's process tree (0 for unknown).
func (s *Scope) Depth(pid int64) int {
	if s == nil {
		return 0
	}
	return s.depth[pid]
}

// Name is pid's image base name, "" when unknown.
func (s *Scope) Name(pid int64) string {
	if s == nil {
		return ""
	}
	if p := s.procs[pid]; p != nil {
		return BaseName(p.Image)
	}
	return ""
}

// Tree is the process forest: in-scope processes only unless all.
func (s *Scope) Tree(all bool) []*Proc {
	var list []*Proc
	for _, p := range s.procs {
		p.Children = nil
		if all || p.InScope {
			list = append(list, p)
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].order < list[j].order })
	byPID := map[int64]*Proc{}
	for _, p := range list {
		byPID[p.PID] = p
	}
	var roots []*Proc
	for _, p := range list {
		if parent, ok := byPID[p.PPID]; ok && p.PPID != p.PID && !ancestor(p, parent, byPID) {
			parent.Children = append(parent.Children, p)
		} else {
			roots = append(roots, p)
		}
	}
	return roots
}

// ancestor reports whether p is an ancestor of q (a pid reuse cycle).
func ancestor(p, q *Proc, byPID map[int64]*Proc) bool {
	for i := 0; q != nil && i < 64; i++ {
		if q == p {
			return true
		}
		q = byPID[q.PPID]
	}
	return false
}

// BaseName is a Windows or POSIX path's last element.
func BaseName(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	return p
}
