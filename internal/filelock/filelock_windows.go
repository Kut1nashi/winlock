//go:build windows

package filelock

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"syscall"
	"time"
	"unsafe"

	"github.com/Kut1nashi/winlock/internal/model"
	"github.com/Kut1nashi/winlock/internal/procinfo"
)

const (
	errorSuccess  = 0
	errorMoreData = 234

	cchRmSessionKey  = 32
	cchRmMaxAppName  = 255
	cchRmMaxSvcName  = 63
	defaultBatchSize = 64
	defaultMaxFiles  = 2000
	maxRmRetries     = 6

	rmUnknownApp  = 0
	rmMainWindow  = 1
	rmOtherWindow = 2
	rmService     = 3
	rmExplorer    = 4
	rmConsole     = 5
	rmCritical    = 1000
)

var (
	modRstrtmgr = syscall.NewLazyDLL("rstrtmgr.dll")

	procRmStartSession      = modRstrtmgr.NewProc("RmStartSession")
	procRmRegisterResources = modRstrtmgr.NewProc("RmRegisterResources")
	procRmGetList           = modRstrtmgr.NewProc("RmGetList")
	procRmEndSession        = modRstrtmgr.NewProc("RmEndSession")
)

type rmUniqueProcess struct {
	ProcessID        uint32
	ProcessStartTime syscall.Filetime
}

// rmProcessInfo matches Windows SDK RM_PROCESS_INFO on amd64 (668 bytes total).
type rmProcessInfo struct {
	Process          rmUniqueProcess              // offset 0, size 12
	AppName          [cchRmMaxAppName + 1]uint16  // offset 12, size 512
	ServiceShortName [cchRmMaxSvcName + 1]uint16  // offset 524, size 128
	ApplicationType  uint32                       // offset 652, size 4
	AppStatus        uint32                       // offset 656, size 4
	TSSessionID      uint32                       // offset 660, size 4
	Restartable      int32                        // offset 664, size 4
}

// QueryOptions configures file lock scanning behavior.
type QueryOptions struct {
	Recursive   bool
	MaxFiles    int
	BatchSize   int
	IncludeTree bool
}

// QueryResult holds discovered file lock entries and non-fatal scan warnings.
type QueryResult struct {
	Entries  []model.FileLockEntry
	Warnings []string
}

// QueryPaths inspects one or more files or directories for locking processes via Windows Restart Manager.
func QueryPaths(paths []string, opts QueryOptions) (*QueryResult, error) {
	if len(paths) == 0 {
		return &QueryResult{}, nil
	}
	if opts.MaxFiles <= 0 {
		opts.MaxFiles = defaultMaxFiles
	}
	if opts.BatchSize <= 0 {
		opts.BatchSize = defaultBatchSize
	}

	files, warnings := expandPaths(paths, opts.Recursive, opts.MaxFiles)
	if len(files) == 0 {
		return &QueryResult{Warnings: warnings}, nil
	}

	// Track unique locking processes keyed by (PID, AppName, ServiceShortName).
	type procKey struct {
		pid  uint32
		app  string
		svc  string
	}
	type aggregated struct {
		raw   rmProcessInfo
		app   string
		svc   string
		files map[string]bool
	}

	agg := make(map[procKey]*aggregated)

	addMatch := func(info rmProcessInfo, file string) {
		app := syscall.UTF16ToString(info.AppName[:])
		svc := syscall.UTF16ToString(info.ServiceShortName[:])
		k := procKey{pid: info.Process.ProcessID, app: app, svc: svc}
		entry, ok := agg[k]
		if !ok {
			entry = &aggregated{
				raw:   info,
				app:   app,
				svc:   svc,
				files: make(map[string]bool),
			}
			agg[k] = entry
		}
		entry.files[file] = true
	}

	for start := 0; start < len(files); start += opts.BatchSize {
		end := start + opts.BatchSize
		if end > len(files) {
			end = len(files)
		}
		batch := files[start:end]

		infos, err := queryBatch(batch)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("Restart Manager batch query failed (%d files): %v", len(batch), err))
			continue
		}
		if len(infos) == 0 {
			continue
		}

		// Fast path: if the batch only has 1 file, we already know exact attribution.
		if len(batch) == 1 {
			for _, info := range infos {
				addMatch(info, batch[0])
			}
			continue
		}

		// Narrow down per file so every PID reports the exact locked file(s).
		matchedAny := false
		for _, f := range batch {
			singleInfos, err := queryBatch([]string{f})
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("failed to inspect %s: %v", f, err))
				continue
			}
			for _, info := range singleInfos {
				matchedAny = true
				addMatch(info, f)
			}
		}
		if !matchedAny {
			// Fallback in case a transient lock released between batch and per-file checks.
			for _, info := range infos {
				addMatch(info, batch[0])
			}
		}
	}

	if len(agg) == 0 {
		return &QueryResult{Warnings: warnings}, nil
	}

	snap, snapErr := procinfo.Capture()
	if snapErr != nil {
		warnings = append(warnings, fmt.Sprintf("process snapshot warning: %v", snapErr))
	}

	entries := make([]model.FileLockEntry, 0, len(agg))
	for _, a := range agg {
		pid := a.raw.Process.ProcessID
		detail := snap.Detail(pid, opts.IncludeTree)

		fileList := make([]string, 0, len(a.files))
		for f := range a.files {
			fileList = append(fileList, f)
		}
		sort.Strings(fileList)

		startTime := detail.StartTime
		if startTime == "" {
			if nsec := a.raw.Process.ProcessStartTime.Nanoseconds(); nsec > 0 {
				startTime = time.Unix(0, nsec).Local().Format(time.RFC3339)
			}
		}

		name := detail.Name
		if name == "" {
			name = a.app
		}

		entries = append(entries, model.FileLockEntry{
			PID:              pid,
			ParentPID:        detail.ParentPID,
			Name:             name,
			AppName:          a.app,
			ServiceShortName: a.svc,
			AppType:          appTypeString(a.raw.ApplicationType),
			ImagePath:        detail.ImagePath,
			CommandLine:      detail.CommandLine,
			StartTime:        startTime,
			AccessLimited:    detail.AccessLimited,
			SessionID:        a.raw.TSSessionID,
			Restartable:      a.raw.Restartable != 0,
			Files:            fileList,
			Ancestors:        detail.Ancestors,
		})
	}

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].PID != entries[j].PID {
			return entries[i].PID < entries[j].PID
		}
		return entries[i].AppName < entries[j].AppName
	})

	return &QueryResult{
		Entries:  entries,
		Warnings: warnings,
	}, nil
}

func expandPaths(inputs []string, recursive bool, maxFiles int) ([]string, []string) {
	seen := make(map[string]bool)
	var files []string
	var warnings []string

	addFile := func(p string) bool {
		abs, err := filepath.Abs(p)
		if err != nil {
			abs = p
		}
		clean := filepath.Clean(abs)
		if seen[clean] {
			return true
		}
		if len(files) >= maxFiles {
			warnings = append(warnings, fmt.Sprintf("reached --max-files limit (%d); remaining files skipped", maxFiles))
			return false
		}
		seen[clean] = true
		files = append(files, clean)
		return true
	}

	for _, raw := range inputs {
		abs, err := filepath.Abs(raw)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("invalid path %q: %v", raw, err))
			continue
		}
		info, err := os.Stat(abs)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("cannot access %q: %v", abs, err))
			continue
		}

		if !info.IsDir() {
			if !addFile(abs) {
				break
			}
			continue
		}

		if !recursive {
			warnings = append(warnings, fmt.Sprintf("%q is a directory; pass -r/--recursive to scan files inside it", abs))
			continue
		}

		stop := false
		walkErr := filepath.WalkDir(abs, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("skipped %q: %v", path, err))
				if d != nil && d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				return nil
			}
			if d.Type()&fs.ModeSymlink != 0 {
				return nil
			}
			if !addFile(path) {
				stop = true
				return filepath.SkipAll
			}
			return nil
		})
		if walkErr != nil && walkErr != filepath.SkipAll {
			warnings = append(warnings, fmt.Sprintf("walk error in %q: %v", abs, walkErr))
		}
		if stop {
			break
		}
	}

	return files, warnings
}

func queryBatch(files []string) ([]rmProcessInfo, error) {
	if len(files) == 0 {
		return nil, nil
	}

	var sessionHandle uint32
	var sessionKey [cchRmSessionKey + 1]uint16

	r1, _, _ := procRmStartSession.Call(
		uintptr(unsafe.Pointer(&sessionHandle)),
		0,
		uintptr(unsafe.Pointer(&sessionKey[0])),
	)
	if r1 != errorSuccess {
		return nil, fmt.Errorf("RmStartSession failed with Win32 error %d", r1)
	}
	defer procRmEndSession.Call(uintptr(sessionHandle))

	ptrs := make([]*uint16, 0, len(files))
	for _, f := range files {
		p, err := syscall.UTF16PtrFromString(f)
		if err != nil {
			continue
		}
		ptrs = append(ptrs, p)
	}
	if len(ptrs) == 0 {
		return nil, nil
	}

	r1, _, _ = procRmRegisterResources.Call(
		uintptr(sessionHandle),
		uintptr(len(ptrs)),
		uintptr(unsafe.Pointer(&ptrs[0])),
		0,
		0,
		0,
		0,
	)
	runtime.KeepAlive(ptrs)
	if r1 != errorSuccess {
		return nil, fmt.Errorf("RmRegisterResources failed with Win32 error %d", r1)
	}

	var procInfoNeeded uint32
	var procInfoCount uint32
	var rebootReasons uint32

	// First probe required buffer size.
	r1, _, _ = procRmGetList.Call(
		uintptr(sessionHandle),
		uintptr(unsafe.Pointer(&procInfoNeeded)),
		uintptr(unsafe.Pointer(&procInfoCount)),
		0,
		uintptr(unsafe.Pointer(&rebootReasons)),
	)
	if r1 == errorSuccess && procInfoNeeded == 0 {
		return nil, nil
	}
	if r1 != errorMoreData && r1 != errorSuccess {
		return nil, fmt.Errorf("RmGetList probe failed with Win32 error %d", r1)
	}

	for attempt := 0; attempt < maxRmRetries; attempt++ {
		allocSize := procInfoNeeded + 4
		if allocSize == 0 {
			allocSize = 4
		}
		buf := make([]rmProcessInfo, allocSize)
		procInfoCount = allocSize
		procInfoNeeded = 0
		rebootReasons = 0

		r1, _, _ = procRmGetList.Call(
			uintptr(sessionHandle),
			uintptr(unsafe.Pointer(&procInfoNeeded)),
			uintptr(unsafe.Pointer(&procInfoCount)),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&rebootReasons)),
		)
		if r1 == errorSuccess {
			return buf[:procInfoCount], nil
		}
		if r1 == errorMoreData {
			continue
		}
		return nil, fmt.Errorf("RmGetList failed with Win32 error %d", r1)
	}

	return nil, fmt.Errorf("RmGetList kept returning ERROR_MORE_DATA after %d retries", maxRmRetries)
}

func appTypeString(t uint32) string {
	switch t {
	case rmUnknownApp:
		return "Unknown"
	case rmMainWindow:
		return "MainWindow"
	case rmOtherWindow:
		return "OtherWindow"
	case rmService:
		return "Service"
	case rmExplorer:
		return "Explorer"
	case rmConsole:
		return "Console"
	case rmCritical:
		return "Critical"
	default:
		return fmt.Sprintf("Unknown(%d)", t)
	}
}
