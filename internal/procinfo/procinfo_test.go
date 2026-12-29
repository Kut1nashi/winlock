//go:build windows

package procinfo

import (
	"os"
	"strings"
	"testing"
)

func TestCaptureAndSelfDetail(t *testing.T) {
	snap, err := Capture()
	if err != nil {
		t.Fatalf("Capture failed: %v", err)
	}

	selfPID := uint32(os.Getpid())
	ppid := uint32(os.Getppid())

	if _, ok := snap.ByPID[selfPID]; !ok {
		t.Fatalf("expected self PID %d in snapshot", selfPID)
	}

	ancestors := snap.Ancestors(selfPID)
	if len(ancestors) == 0 {
		t.Fatalf("expected non-empty ancestor chain for PID %d", selfPID)
	}
	foundParent := false
	for _, a := range ancestors {
		if a.PID == ppid {
			foundParent = true
			break
		}
	}
	if !foundParent {
		t.Fatalf("expected parent PID %d in ancestors %+v", ppid, ancestors)
	}

	detail := snap.Detail(selfPID, true)
	if detail.ImagePath == "" {
		t.Fatalf("expected non-empty ImagePath for self PID %d", selfPID)
	}
	if detail.StartTime == "" {
		t.Fatalf("expected non-empty StartTime for self PID %d", selfPID)
	}
	if detail.CommandLine == "" {
		t.Fatalf("expected non-empty CommandLine for self PID %d (accessLimited=%v)", selfPID, detail.AccessLimited)
	}

	tree := FormatTree(detail.Ancestors, detail.PID, detail.Name)
	if !strings.Contains(tree, detail.Name) {
		t.Fatalf("expected tree %q to contain %q", tree, detail.Name)
	}
}

func TestDescendantsPostOrder(t *testing.T) {
	snap := &Snapshot{
		ByPID: map[uint32]Entry{
			10: {PID: 10, ParentPID: 1, Name: "root.exe"},
			20: {PID: 20, ParentPID: 10, Name: "child.exe"},
			30: {PID: 30, ParentPID: 20, Name: "grandchild.exe"},
		},
		Children: map[uint32][]uint32{
			10: {20},
			20: {30},
		},
	}

	desc := snap.Descendants(10)
	if len(desc) != 2 || desc[0] != 30 || desc[1] != 20 {
		t.Fatalf("expected post-order [30 20], got %v", desc)
	}
}
