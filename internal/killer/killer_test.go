//go:build windows

package killer

import (
	"os"
	"testing"
)

func TestIsProtectedBlacklist(t *testing.T) {
	selfPID := uint32(os.Getpid())
	parentPID := uint32(os.Getppid())
	ancestors := map[uint32]bool{parentPID: true}

	cases := []struct {
		name    string
		pid     uint32
		proc    string
		appType string
		want    bool
	}{
		{"idle pid 0", 0, "System Idle Process", "", true},
		{"system pid 4", 4, "System", "", true},
		{"self pid", selfPID, "winlock.exe", "", true},
		{"parent pid", parentPID, "pwsh.exe", "", true},
		{"lsass", 99999, "lsass.exe", "", true},
		{"csrss uppercase", 99998, "CSRSS.EXE", "", true},
		{"explorer", 99997, "explorer.exe", "", true},
		{"rm critical", 99996, "custom.exe", "Critical", true},
		{"normal user proc", 99995, "node.exe", "Console", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, reason := IsProtected(tc.pid, tc.proc, tc.appType, selfPID, ancestors)
			if got != tc.want {
				t.Fatalf("IsProtected(%d, %q, %q) = (%v, %q), want %v", tc.pid, tc.proc, tc.appType, got, reason, tc.want)
			}
		})
	}
}

func TestTerminateRefusesNonInteractiveWithoutYes(t *testing.T) {
	actions, err := Terminate([]Target{{PID: 99995, Name: "fake.exe"}}, Options{
		Yes:         false,
		Interactive: false,
	})
	if err == nil {
		t.Fatal("expected error when non-interactive without --yes")
	}
	if len(actions) != 1 || actions[0].Status != "skipped" {
		t.Fatalf("expected skipped action, got %+v", actions)
	}
}

func TestTerminateSkipsProtectedProcesses(t *testing.T) {
	selfPID := uint32(os.Getpid())
	parentPID := uint32(os.Getppid())

	actions, err := Terminate([]Target{
		{PID: 4, Name: "System"},
		{PID: selfPID, Name: "winlock.test.exe"},
		{PID: parentPID, Name: "go.exe"},
		{PID: 12345, Name: "lsass.exe"},
	}, Options{Yes: true})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, a := range actions {
		if a.Status != "skipped" {
			t.Fatalf("expected protected PID %d (%s) to be skipped, got %+v", a.PID, a.Name, a)
		}
	}
}
