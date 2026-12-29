//go:build windows

package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Kut1nashi/winlock/internal/model"
)

func TestHelperCLIFileLock(t *testing.T) {
	if os.Getenv("WINLOCK_CLI_FILE_HELPER") != "1" {
		return
	}
	path := os.Getenv("WINLOCK_CLI_FILE_PATH")
	hold := os.Getenv("WINLOCK_CLI_FILE_HOLD")

	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		os.Exit(2)
	}
	defer f.Close()
	fmt.Println("READY")
	if hold != "" {
		if d, err := time.ParseDuration(hold); err == nil {
			time.Sleep(d)
			os.Exit(0)
		}
	}
	time.Sleep(60 * time.Second)
}

func TestHelperCLIPort(t *testing.T) {
	if os.Getenv("WINLOCK_CLI_PORT_HELPER") != "1" {
		return
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		os.Exit(2)
	}
	defer ln.Close()
	fmt.Printf("READY %d\n", ln.Addr().(*net.TCPAddr).Port)
	time.Sleep(60 * time.Second)
}

func startCLIFileHelper(t *testing.T, path, hold string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperCLIFileLock$")
	cmd.Env = append(os.Environ(),
		"WINLOCK_CLI_FILE_HELPER=1",
		"WINLOCK_CLI_FILE_PATH="+path,
		"WINLOCK_CLI_FILE_HOLD="+hold,
	)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "READY" {
		_ = cmd.Process.Kill()
		t.Fatalf("helper not ready: %q %v", line, err)
	}
	return cmd
}

func TestCLIFileDryRunAndKillAndRemove(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "locked.txt")
	if err := os.WriteFile(target, []byte("hello"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	cmd := startCLIFileHelper(t, target, "")
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()
	helperPID := uint32(cmd.Process.Pid)

	// 1. Dry-run must detect lock and NOT kill process.
	var out, errBuf bytes.Buffer
	code := Run([]string{"file", target, "--tree", "--json", "--dry-run", "--no-color"}, &out, &errBuf, strings.NewReader(""))
	if code != 0 {
		t.Fatalf("dry-run exit=%d stderr=%s", code, errBuf.String())
	}
	var rep model.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("invalid json: %v\nraw=%s", err, out.String())
	}
	if len(rep.FileLocks) == 0 || rep.FileLocks[0].PID != helperPID {
		t.Fatalf("expected PID %d in file_locks: %+v", helperPID, rep.FileLocks)
	}
	if len(rep.KillActions) == 0 || rep.KillActions[0].Status != "dry_run" {
		t.Fatalf("expected dry_run kill action, got %+v", rep.KillActions)
	}

	// 2. Kill with --yes terminates process so os.Remove succeeds immediately.
	out.Reset()
	errBuf.Reset()
	code = Run([]string{"file", target, "--kill", "--yes", "--json"}, &out, &errBuf, strings.NewReader(""))
	if code != 0 {
		t.Fatalf("kill exit=%d stderr=%s", code, errBuf.String())
	}
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if len(rep.KillActions) == 0 || rep.KillActions[0].Status != "killed" {
		t.Fatalf("expected killed action, got %+v", rep.KillActions)
	}

	if err := os.Remove(target); err != nil {
		t.Fatalf("os.Remove failed after kill: %v", err)
	}
}

func TestCLIPortKillAndRebind(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperCLIPort$")
	cmd.Env = append(os.Environ(), "WINLOCK_CLI_PORT_HELPER=1")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatalf("read ready: %v", err)
	}
	fields := strings.Fields(line)
	port, _ := strconv.Atoi(fields[1])
	portStr := strconv.Itoa(port)

	var out, errBuf bytes.Buffer
	code := Run([]string{"port", portStr, "--proto", "tcp", "--listen-only", "--kill", "--yes", "--json"}, &out, &errBuf, strings.NewReader(""))
	if code != 0 {
		t.Fatalf("port kill exit=%d stderr=%s", code, errBuf.String())
	}
	var rep model.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if len(rep.PortLocks) == 0 || rep.PortLocks[0].PID != uint32(cmd.Process.Pid) {
		t.Fatalf("expected helper PID in port_locks: %+v", rep.PortLocks)
	}

	// Verify port can be rebound immediately after termination.
	ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("expected port %d to be reusable after kill: %v", port, err)
	}
	_ = ln.Close()
}

func TestCLIWatchFileReleaseAndTimeout(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "watch.bin")
	if err := os.WriteFile(target, []byte("watch"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	// Release within 350ms -> exit code 0.
	cmd := startCLIFileHelper(t, target, "350ms")
	defer cmd.Process.Wait()

	var out, errBuf bytes.Buffer
	code := Run([]string{"watch", "file", target, "--interval", "80ms", "--timeout", "3s", "--json"}, &out, &errBuf, strings.NewReader(""))
	if code != 0 {
		t.Fatalf("watch release expected exit 0, got %d (out=%s err=%s)", code, out.String(), errBuf.String())
	}
	var res model.WatchResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("invalid watch json: %v", err)
	}
	if !res.Released {
		t.Fatalf("expected released=true, got %+v", res)
	}

	// Timeout scenario -> exit code 2.
	cmd2 := startCLIFileHelper(t, target, "")
	defer func() {
		_ = cmd2.Process.Kill()
		_, _ = cmd2.Process.Wait()
	}()
	out.Reset()
	errBuf.Reset()
	code = Run([]string{"watch", "file", target, "--interval", "60ms", "--timeout", "220ms", "--json"}, &out, &errBuf, strings.NewReader(""))
	if code != exitTimeout {
		t.Fatalf("watch timeout expected exit %d, got %d (out=%s err=%s)", exitTimeout, code, out.String(), errBuf.String())
	}
}
