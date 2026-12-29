//go:build windows

package filelock

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"
)

func TestRMProcessInfoLayout(t *testing.T) {
	// Windows SDK amd64 sizeof(RM_PROCESS_INFO) is 668 bytes.
	if got := unsafe.Sizeof(rmProcessInfo{}); got != 668 {
		t.Fatalf("unexpected sizeof(rmProcessInfo): got %d, want 668", got)
	}
}

func TestHelperLockFile(t *testing.T) {
	if os.Getenv("WINLOCK_TEST_FILE_HELPER") != "1" {
		return
	}
	path := os.Getenv("WINLOCK_TEST_FILE_PATH")
	hold := os.Getenv("WINLOCK_TEST_FILE_HOLD")

	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open failed: %v\n", err)
		os.Exit(2)
	}
	defer f.Close()

	fmt.Println("READY")
	if hold != "" {
		d, err := time.ParseDuration(hold)
		if err == nil {
			time.Sleep(d)
			os.Exit(0)
		}
	}
	// Block until terminated.
	time.Sleep(60 * time.Second)
}

func startFileLocker(t *testing.T, targetPath string, hold string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperLockFile$")
	cmd.Env = append(os.Environ(),
		"WINLOCK_TEST_FILE_HELPER=1",
		"WINLOCK_TEST_FILE_PATH="+targetPath,
		"WINLOCK_TEST_FILE_HOLD="+hold,
	)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe failed: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("failed to start helper: %v", err)
	}

	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "READY" {
		_ = cmd.Process.Kill()
		t.Fatalf("helper did not report READY (line=%q, err=%v)", line, err)
	}
	return cmd
}

func TestQuerySingleAndRecursiveFileLock(t *testing.T) {
	dir := t.TempDir()
	nested := filepath.Join(dir, "sub", "deep")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatalf("MkdirAll failed: %v", err)
	}
	lockedFile := filepath.Join(nested, "locked.bin")
	if err := os.WriteFile(lockedFile, []byte("winlock-test"), 0o600); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	cmd := startFileLocker(t, lockedFile, "")
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()
	helperPID := uint32(cmd.Process.Pid)

	// Single file query.
	res, err := QueryPaths([]string{lockedFile}, QueryOptions{IncludeTree: true})
	if err != nil {
		t.Fatalf("QueryPaths(single) failed: %v", err)
	}
	found := false
	for _, e := range res.Entries {
		if e.PID == helperPID {
			found = true
			if e.ImagePath == "" {
				t.Fatalf("expected non-empty ImagePath for PID %d", helperPID)
			}
			if len(e.Ancestors) == 0 {
				t.Fatalf("expected non-empty ancestors for PID %d", helperPID)
			}
		}
	}
	if !found {
		t.Fatalf("expected helper PID %d in single file locks: %+v (warnings=%v)", helperPID, res.Entries, res.Warnings)
	}

	// Recursive directory scan.
	recRes, err := QueryPaths([]string{dir}, QueryOptions{Recursive: true})
	if err != nil {
		t.Fatalf("QueryPaths(recursive) failed: %v", err)
	}
	found = false
	for _, e := range recRes.Entries {
		if e.PID == helperPID {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected helper PID %d in recursive locks: %+v (warnings=%v)", helperPID, recRes.Entries, recRes.Warnings)
	}
}
