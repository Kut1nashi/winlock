//go:build windows

package killer

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"

	"github.com/Kut1nashi/winlock/internal/model"
	"github.com/Kut1nashi/winlock/internal/procinfo"
)

const (
	processTerminate = 0x0001
	synchronize      = 0x00100000
	waitTimeoutMS    = 5000
)

var (
	modKernel32 = syscall.NewLazyDLL("kernel32.dll")

	procOpenProcess         = modKernel32.NewProc("OpenProcess")
	procTerminateProcess    = modKernel32.NewProc("TerminateProcess")
	procWaitForSingleObject = modKernel32.NewProc("WaitForSingleObject")
	procCloseHandle         = modKernel32.NewProc("CloseHandle")
)

// protectedNames lists critical Windows system processes and explorer.exe that must never be killed.
var protectedNames = map[string]string{
	"csrss.exe":       "critical Windows subsystem process",
	"wininit.exe":     "critical Windows initialization process",
	"winlogon.exe":    "critical Windows logon process",
	"lsass.exe":       "critical Windows security authority process",
	"smss.exe":        "critical Windows session manager process",
	"services.exe":    "critical Windows service control manager",
	"svchost.exe":     "shared Windows service host process",
	"dwm.exe":         "critical Desktop Window Manager process",
	"fontdrvhost.exe": "critical Windows font driver host process",
	"sihost.exe":      "Windows Shell Infrastructure Host process",
	"explorer.exe":    "Windows Shell Explorer process (protected by default)",
}

// Target describes a candidate process to terminate.
type Target struct {
	PID     uint32
	Name    string
	AppType string
}

// Options controls safety guards and termination behavior.
type Options struct {
	KillTree      bool
	DryRun        bool
	Yes           bool
	Interactive   bool
	Stdin         io.Reader
	PromptOut     io.Writer
}

type plannedItem struct {
	pid    uint32
	name   string
	role   string
	reason string // non-empty means skip
}

// IsProtected checks whether a process is blocked by hard-coded safety rules.
func IsProtected(pid uint32, name string, appType string, selfPID uint32, selfAncestors map[uint32]bool) (bool, string) {
	if pid <= 4 {
		return true, fmt.Sprintf("kernel/system PID %d is protected", pid)
	}
	if pid == selfPID {
		return true, "refusing to terminate winlock itself"
	}
	if selfAncestors[pid] {
		return true, "refusing to terminate ancestor process in current terminal chain"
	}
	if strings.EqualFold(appType, "Critical") {
		return true, "Restart Manager classified this process as Critical (RmCritical)"
	}

	norm := strings.ToLower(baseName(strings.TrimSpace(name)))
	if reason, blocked := protectedNames[norm]; blocked {
		return true, reason
	}

	return false, ""
}

// Terminate evaluates safety guards and terminates targets (and optionally their descendants).
// In dry-run mode, no process is terminated.
func Terminate(targets []Target, opts Options) ([]model.KillAction, error) {
	if len(targets) == 0 {
		return nil, nil
	}

	snap, err := procinfo.Capture()
	if err != nil {
		return nil, fmt.Errorf("failed to capture process snapshot for safety checks: %w", err)
	}

	selfPID := uint32(os.Getpid())
	selfAncestors := snap.AncestorPIDSet(selfPID)

	plan := buildPlan(targets, opts.KillTree, snap, selfPID, selfAncestors)

	actionable := 0
	for _, p := range plan {
		if p.reason == "" {
			actionable++
		}
	}

	if actionable > 0 && !opts.DryRun && !opts.Yes {
		if !opts.Interactive {
			return planToSkippedActions(plan, "non-interactive session without --yes/-y"),
				fmt.Errorf("refusing to terminate %d process(es) in non-interactive mode; re-run with --yes (-y) or preview with --dry-run", actionable)
		}
		if !confirm(opts.Stdin, opts.PromptOut, actionable) {
			return planToSkippedActions(plan, "aborted by user"), nil
		}
	}

	actions := make([]model.KillAction, 0, len(plan))
	for _, p := range plan {
		if p.reason != "" {
			actions = append(actions, model.KillAction{
				PID:    p.pid,
				Name:   p.name,
				Role:   p.role,
				Status: "skipped",
				Reason: p.reason,
			})
			continue
		}
		if opts.DryRun {
			actions = append(actions, model.KillAction{
				PID:    p.pid,
				Name:   p.name,
				Role:   p.role,
				Status: "dry_run",
				Reason: "would terminate process",
			})
			continue
		}

		if err := killPID(p.pid); err != nil {
			actions = append(actions, model.KillAction{
				PID:    p.pid,
				Name:   p.name,
				Role:   p.role,
				Status: "failed",
				Reason: err.Error(),
			})
			continue
		}

		actions = append(actions, model.KillAction{
			PID:    p.pid,
			Name:   p.name,
			Role:   p.role,
			Status: "killed",
		})
	}

	return actions, nil
}

func buildPlan(targets []Target, killTree bool, snap *procinfo.Snapshot, selfPID uint32, selfAncestors map[uint32]bool) []plannedItem {
	seen := make(map[uint32]bool)
	var plan []plannedItem

	for _, t := range targets {
		name := t.Name
		if name == "" {
			if e, ok := snap.ByPID[t.PID]; ok {
				name = e.Name
			}
		}

		if blocked, reason := IsProtected(t.PID, name, t.AppType, selfPID, selfAncestors); blocked {
			if !seen[t.PID] {
				seen[t.PID] = true
				plan = append(plan, plannedItem{
					pid:    t.PID,
					name:   name,
					role:   "target",
					reason: reason,
				})
			}
			continue
		}

		if killTree {
			// Descendants are returned in post-order (leaves first).
			for _, descPID := range snap.Descendants(t.PID) {
				if seen[descPID] {
					continue
				}
				seen[descPID] = true
				descName := ""
				if e, ok := snap.ByPID[descPID]; ok {
					descName = e.Name
				}
				blocked, reason := IsProtected(descPID, descName, "", selfPID, selfAncestors)
				if blocked {
					plan = append(plan, plannedItem{
						pid:    descPID,
						name:   descName,
						role:   "descendant",
						reason: reason,
					})
				} else {
					plan = append(plan, plannedItem{
						pid:  descPID,
						name: descName,
						role: "descendant",
					})
				}
			}
		}

		if !seen[t.PID] {
			seen[t.PID] = true
			plan = append(plan, plannedItem{
				pid:  t.PID,
				name: name,
				role: "target",
			})
		}
	}

	return plan
}

func planToSkippedActions(plan []plannedItem, abortReason string) []model.KillAction {
	actions := make([]model.KillAction, 0, len(plan))
	for _, p := range plan {
		reason := p.reason
		if reason == "" {
			reason = abortReason
		}
		actions = append(actions, model.KillAction{
			PID:    p.pid,
			Name:   p.name,
			Role:   p.role,
			Status: "skipped",
			Reason: reason,
		})
	}
	return actions
}

func confirm(in io.Reader, out io.Writer, count int) bool {
	if in == nil {
		in = os.Stdin
	}
	if out == nil {
		out = os.Stderr
	}
	fmt.Fprintf(out, "Terminate %d process(es)? [y/N]: ", count)
	reader := bufio.NewReader(in)
	line, err := reader.ReadString('\n')
	if err != nil && len(line) == 0 {
		return false
	}
	ans := strings.ToLower(strings.TrimSpace(line))
	return ans == "y" || ans == "yes"
}

func killPID(pid uint32) error {
	h, _, err := procOpenProcess.Call(processTerminate|synchronize, 0, uintptr(pid))
	if h == 0 {
		return fmt.Errorf("OpenProcess failed: %w", err)
	}
	defer procCloseHandle.Call(h)

	ret, _, termErr := procTerminateProcess.Call(h, 1)
	if ret == 0 {
		return fmt.Errorf("TerminateProcess failed: %w", termErr)
	}

	// Wait briefly so file handles and sockets are released before returning.
	procWaitForSingleObject.Call(h, waitTimeoutMS)
	return nil
}

func baseName(path string) string {
	idx := strings.LastIndexAny(path, `\/`)
	if idx >= 0 && idx+1 < len(path) {
		return path[idx+1:]
	}
	return path
}
