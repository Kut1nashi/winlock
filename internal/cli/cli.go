//go:build windows

package cli

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/Kut1nashi/winlock/internal/filelock"
	"github.com/Kut1nashi/winlock/internal/killer"
	"github.com/Kut1nashi/winlock/internal/model"
	"github.com/Kut1nashi/winlock/internal/portlock"
	"github.com/Kut1nashi/winlock/internal/version"
)

const (
	exitOK      = 0
	exitError   = 1
	exitTimeout = 2
)

var (
	modKernel32        = syscall.NewLazyDLL("kernel32.dll")
	procGetConsoleMode = modKernel32.NewProc("GetConsoleMode")
)

// Run executes the winlock CLI and returns a process exit code.
func Run(args []string, stdout, stderr io.Writer, stdin io.Reader) int {
	if len(args) == 0 {
		printUsage(stderr)
		return exitError
	}

	switch args[0] {
	case "-h", "--help", "help":
		printUsage(stdout)
		return exitOK
	case "-v", "--version", "version":
		fmt.Fprintf(stdout, "winlock %s\n", version.Version)
		return exitOK
	case "file":
		return runFile(args[1:], stdout, stderr, stdin)
	case "port":
		return runPort(args[1:], stdout, stderr, stdin)
	case "watch":
		return runWatch(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "error: unknown command %q\n\n", args[0])
		printUsage(stderr)
		return exitError
	}
}

type commonOpts struct {
	recursive  bool
	maxFiles   int
	proto      string
	listenOnly bool
	tree       bool
	jsonOut    bool
	kill       bool
	killTree   bool
	dryRun     bool
	yes        bool
	noColor    bool
	interval   time.Duration
	timeout    time.Duration
	help       bool
}

func defaultOpts() commonOpts {
	return commonOpts{
		maxFiles: 2000,
		proto:    "all",
		interval: 200 * time.Millisecond,
		timeout:  30 * time.Second,
	}
}

// parseMixedArgs parses flags interleaved anywhere with positional arguments.
func parseMixedArgs(args []string, allowed map[string]bool) (commonOpts, []string, error) {
	opts := defaultOpts()
	var positionals []string

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positionals = append(positionals, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			positionals = append(positionals, arg)
			continue
		}

		name := arg
		val := ""
		hasVal := false
		if eq := strings.IndexByte(arg, '='); eq >= 0 {
			name = arg[:eq]
			val = arg[eq+1:]
			hasVal = true
		}

		if name == "-h" || name == "--help" {
			opts.help = true
			return opts, positionals, nil
		}

		if !allowed[name] {
			return opts, nil, fmt.Errorf("unknown flag %q", name)
		}

		takeValue := func() (string, error) {
			if hasVal {
				return val, nil
			}
			if i+1 >= len(args) {
				return "", fmt.Errorf("flag %q requires a value", name)
			}
			i++
			return args[i], nil
		}

		switch name {
		case "-r", "--recursive":
			opts.recursive = true
		case "--max-files":
			s, err := takeValue()
			if err != nil {
				return opts, nil, err
			}
			n, err := strconv.Atoi(s)
			if err != nil || n <= 0 {
				return opts, nil, fmt.Errorf("invalid --max-files value %q (expected positive integer)", s)
			}
			opts.maxFiles = n
		case "--proto":
			s, err := takeValue()
			if err != nil {
				return opts, nil, err
			}
			opts.proto = s
		case "--listen-only":
			opts.listenOnly = true
		case "--tree":
			opts.tree = true
		case "--json":
			opts.jsonOut = true
		case "--kill":
			opts.kill = true
		case "--kill-tree":
			opts.killTree = true
		case "--dry-run":
			opts.dryRun = true
		case "-y", "--yes":
			opts.yes = true
		case "--no-color":
			opts.noColor = true
		case "--interval":
			s, err := takeValue()
			if err != nil {
				return opts, nil, err
			}
			d, err := time.ParseDuration(s)
			if err != nil || d <= 0 {
				return opts, nil, fmt.Errorf("invalid --interval value %q (e.g. 200ms, 1s)", s)
			}
			opts.interval = d
		case "--timeout":
			s, err := takeValue()
			if err != nil {
				return opts, nil, err
			}
			d, err := time.ParseDuration(s)
			if err != nil || d <= 0 {
				return opts, nil, fmt.Errorf("invalid --timeout value %q (e.g. 30s, 2m)", s)
			}
			opts.timeout = d
		}
	}

	return opts, positionals, nil
}

func runFile(args []string, stdout, stderr io.Writer, stdin io.Reader) int {
	allowed := map[string]bool{
		"-r": true, "--recursive": true,
		"--max-files": true,
		"--tree":      true,
		"--json":      true,
		"--kill":      true,
		"--kill-tree": true,
		"--dry-run":   true,
		"-y": true, "--yes": true,
		"--no-color": true,
	}
	opts, paths, err := parseMixedArgs(args, allowed)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitError
	}
	if opts.help {
		printUsage(stdout)
		return exitOK
	}
	if len(paths) == 0 {
		fmt.Fprintln(stderr, "error: winlock file requires at least one file or directory path")
		return exitError
	}

	res, err := filelock.QueryPaths(paths, filelock.QueryOptions{
		Recursive:   opts.recursive,
		MaxFiles:    opts.maxFiles,
		IncludeTree: opts.tree,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitError
	}

	rep := &model.Report{
		Command:   "file",
		Targets:   paths,
		FileLocks: res.Entries,
		Warnings:  res.Warnings,
	}

	var killErr error
	if (opts.kill || opts.dryRun) && len(res.Entries) > 0 {
		targets := make([]killer.Target, 0, len(res.Entries))
		seen := make(map[uint32]bool)
		for _, e := range res.Entries {
			if seen[e.PID] {
				continue
			}
			seen[e.PID] = true
			targets = append(targets, killer.Target{
				PID:     e.PID,
				Name:    e.Name,
				AppType: e.AppType,
			})
		}
		actions, err := killer.Terminate(targets, killer.Options{
			KillTree:    opts.killTree,
			DryRun:      opts.dryRun,
			Yes:         opts.yes,
			Interactive: isInteractive(stdin),
			Stdin:       stdin,
			PromptOut:   stderr,
		})
		rep.KillActions = actions
		killErr = err
	}

	st := styler{enabled: !opts.noColor && !opts.jsonOut && isTerminal(stdout)}
	if opts.jsonOut {
		if err := writeJSON(stdout, rep); err != nil {
			fmt.Fprintf(stderr, "error: failed to write JSON: %v\n", err)
			return exitError
		}
	} else {
		writeFileReport(stdout, rep, opts.tree, st)
	}

	if killErr != nil {
		fmt.Fprintf(stderr, "error: %v\n", killErr)
		return exitError
	}
	return exitOK
}

func runPort(args []string, stdout, stderr io.Writer, stdin io.Reader) int {
	allowed := map[string]bool{
		"--proto":       true,
		"--listen-only": true,
		"--tree":        true,
		"--json":        true,
		"--kill":        true,
		"--kill-tree":   true,
		"--dry-run":     true,
		"-y": true, "--yes": true,
		"--no-color": true,
	}
	opts, portArgs, err := parseMixedArgs(args, allowed)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitError
	}
	if opts.help {
		printUsage(stdout)
		return exitOK
	}

	proto, err := portlock.ParseProtocol(opts.proto)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitError
	}
	ports, err := portlock.ParsePortSpecs(portArgs)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitError
	}

	res, err := portlock.QueryPorts(ports, portlock.QueryOptions{
		Protocol:    proto,
		ListenOnly:  opts.listenOnly,
		IncludeTree: opts.tree,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitError
	}

	rep := &model.Report{
		Command:   "port",
		Ports:     ports,
		PortLocks: res.Entries,
		Warnings:  res.Warnings,
	}

	var killErr error
	if (opts.kill || opts.dryRun) && len(res.Entries) > 0 {
		targets := make([]killer.Target, 0, len(res.Entries))
		seen := make(map[uint32]bool)
		for _, e := range res.Entries {
			if seen[e.PID] {
				continue
			}
			seen[e.PID] = true
			targets = append(targets, killer.Target{
				PID:  e.PID,
				Name: e.Name,
			})
		}
		actions, err := killer.Terminate(targets, killer.Options{
			KillTree:    opts.killTree,
			DryRun:      opts.dryRun,
			Yes:         opts.yes,
			Interactive: isInteractive(stdin),
			Stdin:       stdin,
			PromptOut:   stderr,
		})
		rep.KillActions = actions
		killErr = err
	}

	st := styler{enabled: !opts.noColor && !opts.jsonOut && isTerminal(stdout)}
	if opts.jsonOut {
		if err := writeJSON(stdout, rep); err != nil {
			fmt.Fprintf(stderr, "error: failed to write JSON: %v\n", err)
			return exitError
		}
	} else {
		writePortReport(stdout, rep, opts.tree, st)
	}

	if killErr != nil {
		fmt.Fprintf(stderr, "error: %v\n", killErr)
		return exitError
	}
	return exitOK
}

func runWatch(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		printUsage(stdout)
		if len(args) == 0 {
			return exitError
		}
		return exitOK
	}

	mode := args[0]
	switch mode {
	case "file":
		allowed := map[string]bool{
			"-r": true, "--recursive": true,
			"--max-files": true,
			"--interval":  true,
			"--timeout":   true,
			"--json":      true,
			"--no-color":  true,
		}
		opts, paths, err := parseMixedArgs(args[1:], allowed)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return exitError
		}
		if opts.help {
			printUsage(stdout)
			return exitOK
		}
		if len(paths) == 0 {
			fmt.Fprintln(stderr, "error: winlock watch file requires at least one path")
			return exitError
		}
		return watchLoop("watch file", paths, nil, opts, stdout, stderr, func() ([]uint32, []string, error) {
			res, err := filelock.QueryPaths(paths, filelock.QueryOptions{
				Recursive: opts.recursive,
				MaxFiles:  opts.maxFiles,
			})
			if err != nil {
				return nil, nil, err
			}
			pids := uniquePIDsFromFiles(res.Entries)
			return pids, res.Warnings, nil
		})

	case "port":
		allowed := map[string]bool{
			"--proto":       true,
			"--listen-only": true,
			"--interval":    true,
			"--timeout":     true,
			"--json":        true,
			"--no-color":    true,
		}
		opts, portArgs, err := parseMixedArgs(args[1:], allowed)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return exitError
		}
		if opts.help {
			printUsage(stdout)
			return exitOK
		}
		proto, err := portlock.ParseProtocol(opts.proto)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return exitError
		}
		ports, err := portlock.ParsePortSpecs(portArgs)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return exitError
		}
		return watchLoop("watch port", nil, ports, opts, stdout, stderr, func() ([]uint32, []string, error) {
			res, err := portlock.QueryPorts(ports, portlock.QueryOptions{
				Protocol:   proto,
				ListenOnly: opts.listenOnly,
			})
			if err != nil {
				return nil, nil, err
			}
			pids := uniquePIDsFromPorts(res.Entries)
			return pids, res.Warnings, nil
		})

	default:
		fmt.Fprintf(stderr, "error: unknown watch target %q (expected file or port)\n", mode)
		return exitError
	}
}

func watchLoop(
	cmd string,
	targets []string,
	ports []uint16,
	opts commonOpts,
	stdout, stderr io.Writer,
	check func() ([]uint32, []string, error),
) int {
	start := time.Now()
	deadline := start.Add(opts.timeout)
	polls := 0
	var lastPIDs []uint32
	var lastWarnings []string

	for {
		polls++
		pids, warnings, err := check()
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return exitError
		}
		lastPIDs = pids
		lastWarnings = warnings

		if len(pids) == 0 {
			res := &model.WatchResult{
				Command:  cmd,
				Targets:  targets,
				Ports:    ports,
				Released: true,
				Elapsed:  time.Since(start).Round(time.Millisecond).String(),
				Polls:    polls,
				Warnings: lastWarnings,
			}
			st := styler{enabled: !opts.noColor && !opts.jsonOut && isTerminal(stdout)}
			if opts.jsonOut {
				_ = writeJSON(stdout, res)
			} else {
				writeWatchResult(stdout, res, st)
			}
			return exitOK
		}

		remaining := time.Until(deadline)
		if remaining <= 0 {
			res := &model.WatchResult{
				Command:  cmd,
				Targets:  targets,
				Ports:    ports,
				Released: false,
				Elapsed:  time.Since(start).Round(time.Millisecond).String(),
				Polls:    polls,
				LastPIDs: lastPIDs,
				Warnings: lastWarnings,
			}
			st := styler{enabled: !opts.noColor && !opts.jsonOut && isTerminal(stdout)}
			if opts.jsonOut {
				_ = writeJSON(stdout, res)
			} else {
				writeWatchResult(stdout, res, st)
			}
			return exitTimeout
		}

		sleep := opts.interval
		if sleep > remaining {
			sleep = remaining
		}
		time.Sleep(sleep)
	}
}

func uniquePIDsFromFiles(entries []model.FileLockEntry) []uint32 {
	seen := make(map[uint32]bool, len(entries))
	out := make([]uint32, 0, len(entries))
	for _, e := range entries {
		if !seen[e.PID] {
			seen[e.PID] = true
			out = append(out, e.PID)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func uniquePIDsFromPorts(entries []model.PortLockEntry) []uint32 {
	seen := make(map[uint32]bool, len(entries))
	out := make([]uint32, 0, len(entries))
	for _, e := range entries {
		if !seen[e.PID] {
			seen[e.PID] = true
			out = append(out, e.PID)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	var mode uint32
	ret, _, _ := procGetConsoleMode.Call(f.Fd(), uintptr(unsafe.Pointer(&mode)))
	return ret != 0
}

func isInteractive(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	var mode uint32
	ret, _, _ := procGetConsoleMode.Call(f.Fd(), uintptr(unsafe.Pointer(&mode)))
	return ret != 0
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `winlock %s - Native Windows file lock and port occupancy CLI

Usage:
  winlock file <path...> [options]
  winlock port <port|start-end...> [options]
  winlock watch file <path...> [options]
  winlock watch port <port|start-end...> [options]
  winlock version | --version
  winlock help | --help

File options:
  -r, --recursive        Recursively scan files inside directories
      --max-files N      Maximum files to register during recursive scan (default: 2000)

Port options:
      --proto MODE       Protocol filter: all, tcp, udp (default: all)
      --listen-only      Show only TCP sockets in LISTEN state

Watch options:
      --interval DUR     Polling interval (default: 200ms)
      --timeout DUR      Maximum wait time before exiting with code 2 (default: 30s)

Common options:
      --tree             Show process ancestor chain (root -> ... -> target)
      --json             Output structured JSON
      --kill             Terminate matching processes (read-only by default)
      --kill-tree        Also terminate descendant processes bottom-up
      --dry-run          Preview kill actions without terminating processes
  -y, --yes              Skip interactive confirmation prompt
      --no-color         Disable ANSI color output
`, version.Version)
}
