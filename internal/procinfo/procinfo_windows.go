//go:build windows

package procinfo

import (
	"fmt"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/Kut1nashi/winlock/internal/model"
)

const (
	th32csSnapProcess = 0x00000002

	processQueryLimitedInformation = 0x1000
	processVMRead                  = 0x0010

	processBasicInformationClass = 0

	pebOffsetProcessParameters        = 0x20 // amd64 PEB.ProcessParameters
	processParamsOffsetCommandLine    = 0x70 // amd64 RTL_USER_PROCESS_PARAMETERS.CommandLine
	maxCommandLineBytes               = 32768 * 2
)

var (
	modKernel32 = syscall.NewLazyDLL("kernel32.dll")
	modNtdll    = syscall.NewLazyDLL("ntdll.dll")

	procCreateToolhelp32Snapshot = modKernel32.NewProc("CreateToolhelp32Snapshot")
	procProcess32FirstW          = modKernel32.NewProc("Process32FirstW")
	procProcess32NextW           = modKernel32.NewProc("Process32NextW")
	procOpenProcess              = modKernel32.NewProc("OpenProcess")
	procCloseHandle              = modKernel32.NewProc("CloseHandle")
	procQueryFullProcessImageW   = modKernel32.NewProc("QueryFullProcessImageNameW")
	procGetProcessTimes          = modKernel32.NewProc("GetProcessTimes")
	procReadProcessMemory        = modKernel32.NewProc("ReadProcessMemory")

	procNtQueryInformationProcess = modNtdll.NewProc("NtQueryInformationProcess")
)

type processEntry32W struct {
	Size              uint32
	Usage             uint32
	ProcessID         uint32
	DefaultHeapID     uintptr
	ModuleID          uint32
	Threads           uint32
	ParentProcessID   uint32
	PriClassBase      int32
	Flags             uint32
	ExeFile           [syscall.MAX_PATH]uint16
}

type processBasicInformation struct {
	ExitStatus                   uintptr
	PebBaseAddress               uintptr
	AffinityMask                 uintptr
	BasePriority                 uintptr
	UniqueProcessID              uintptr
	InheritedFromUniqueProcessID uintptr
}

type unicodeString struct {
	Length        uint16
	MaximumLength uint16
	_             uint32 // 64-bit alignment padding before Buffer pointer
	Buffer        uintptr
}

// Entry represents a raw process record from Toolhelp32 snapshot.
type Entry struct {
	PID       uint32
	ParentPID uint32
	Name      string
}

// Snapshot captures a point-in-time view of all running processes and their parent-child links.
type Snapshot struct {
	ByPID    map[uint32]Entry
	Children map[uint32][]uint32
}

// Capture takes a system-wide process snapshot using CreateToolhelp32Snapshot.
func Capture() (*Snapshot, error) {
	handle, _, err := procCreateToolhelp32Snapshot.Call(th32csSnapProcess, 0)
	if handle == uintptr(syscall.InvalidHandle) || handle == 0 {
		return nil, fmt.Errorf("CreateToolhelp32Snapshot failed: %w", err)
	}
	defer procCloseHandle.Call(handle)

	snap := &Snapshot{
		ByPID:    make(map[uint32]Entry, 256),
		Children: make(map[uint32][]uint32, 128),
	}

	var pe processEntry32W
	pe.Size = uint32(unsafe.Sizeof(pe))

	ret, _, _ := procProcess32FirstW.Call(handle, uintptr(unsafe.Pointer(&pe)))
	if ret == 0 {
		return snap, nil
	}

	for {
		name := syscall.UTF16ToString(pe.ExeFile[:])
		if pe.ProcessID == 0 && name == "" {
			name = "System Idle Process"
		}
		entry := Entry{
			PID:       pe.ProcessID,
			ParentPID: pe.ParentProcessID,
			Name:      name,
		}
		snap.ByPID[pe.ProcessID] = entry
		if pe.ParentProcessID != pe.ProcessID {
			snap.Children[pe.ParentProcessID] = append(snap.Children[pe.ParentProcessID], pe.ProcessID)
		}

		pe.Size = uint32(unsafe.Sizeof(pe))
		ret, _, _ = procProcess32NextW.Call(handle, uintptr(unsafe.Pointer(&pe)))
		if ret == 0 {
			break
		}
	}

	return snap, nil
}

// Ancestors returns the ancestor chain from root-most ancestor down to the immediate parent of pid.
// The target pid itself is not included.
func (s *Snapshot) Ancestors(pid uint32) []model.Ancestor {
	if s == nil || pid == 0 {
		return nil
	}

	visited := make(map[uint32]bool, 8)
	visited[pid] = true

	var rev []model.Ancestor
	cur, ok := s.ByPID[pid]
	if !ok {
		return nil
	}

	for {
		ppid := cur.ParentPID
		if ppid == 0 || visited[ppid] {
			break
		}
		parent, exists := s.ByPID[ppid]
		if !exists {
			rev = append(rev, model.Ancestor{PID: ppid, Name: fmt.Sprintf("<exited:%d>", ppid)})
			break
		}
		visited[ppid] = true
		rev = append(rev, model.Ancestor{PID: parent.PID, Name: parent.Name})
		cur = parent
	}

	// Reverse so order is root -> ... -> parent.
	out := make([]model.Ancestor, len(rev))
	for i := range rev {
		out[i] = rev[len(rev)-1-i]
	}
	return out
}

// AncestorPIDSet returns a set containing all ancestor PIDs of pid.
func (s *Snapshot) AncestorPIDSet(pid uint32) map[uint32]bool {
	set := make(map[uint32]bool)
	for _, a := range s.Ancestors(pid) {
		set[a.PID] = true
	}
	return set
}

// Descendants returns all descendant PIDs of pid in post-order (deepest children first),
// suitable for bottom-up tree termination.
func (s *Snapshot) Descendants(pid uint32) []uint32 {
	if s == nil || pid == 0 {
		return nil
	}

	visited := make(map[uint32]bool)
	visited[pid] = true
	var result []uint32

	var dfs func(uint32)
	dfs = func(cur uint32) {
		for _, child := range s.Children[cur] {
			if visited[child] {
				continue
			}
			visited[child] = true
			dfs(child)
			result = append(result, child)
		}
	}

	dfs(pid)
	return result
}

// Detail gathers image path, creation time, optional command line (via PEB), and optional ancestors.
func (s *Snapshot) Detail(pid uint32, includeTree bool) model.ProcessDetail {
	detail := model.ProcessDetail{PID: pid}
	if s != nil {
		if entry, ok := s.ByPID[pid]; ok {
			detail.ParentPID = entry.ParentPID
			detail.Name = entry.Name
		}
		if includeTree {
			detail.Ancestors = s.Ancestors(pid)
		}
	}

	if pid <= 4 {
		if detail.Name == "" {
			if pid == 0 {
				detail.Name = "System Idle Process"
			} else if pid == 4 {
				detail.Name = "System"
			}
		}
		detail.AccessLimited = true
		return detail
	}

	imagePath, startTime, cmdLine, accessLimited := queryProcessInfo(pid)
	detail.ImagePath = imagePath
	detail.StartTime = startTime
	detail.CommandLine = cmdLine
	detail.AccessLimited = accessLimited
	if detail.Name == "" && imagePath != "" {
		detail.Name = baseName(imagePath)
	}
	return detail
}

// FormatTree renders an ancestor chain ending with the target process name and PID.
func FormatTree(ancestors []model.Ancestor, targetPID uint32, targetName string) string {
	parts := make([]string, 0, len(ancestors)+1)
	for _, a := range ancestors {
		name := a.Name
		if name == "" {
			name = "?"
		}
		parts = append(parts, fmt.Sprintf("%s(%d)", name, a.PID))
	}
	name := targetName
	if name == "" {
		name = "?"
	}
	parts = append(parts, fmt.Sprintf("%s(%d)", name, targetPID))
	return strings.Join(parts, " -> ")
}

func queryProcessInfo(pid uint32) (imagePath, startTime, cmdLine string, accessLimited bool) {
	// Prefer limited + VM read so we can inspect PEB command line safely.
	canReadVM := true
	h, _, _ := procOpenProcess.Call(processQueryLimitedInformation|processVMRead, 0, uintptr(pid))
	if h == 0 {
		canReadVM = false
		accessLimited = true
		h, _, _ = procOpenProcess.Call(processQueryLimitedInformation, 0, uintptr(pid))
		if h == 0 {
			return "", "", "", true
		}
	}
	defer procCloseHandle.Call(h)

	imagePath = queryImagePath(h)
	startTime = queryStartTime(h)

	if canReadVM {
		cmd, limited := readCommandLineFromPEB(h)
		cmdLine = cmd
		if limited {
			accessLimited = true
		}
	}

	return imagePath, startTime, cmdLine, accessLimited
}

func queryImagePath(h uintptr) string {
	bufLen := uint32(32768)
	// Start with a practical buffer and grow only if needed.
	buf := make([]uint16, 1024)
	n := uint32(len(buf))
	ret, _, _ := procQueryFullProcessImageW.Call(h, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)))
	if ret != 0 && n > 0 {
		return syscall.UTF16ToString(buf[:n])
	}

	buf = make([]uint16, bufLen)
	n = uint32(len(buf))
	ret, _, _ = procQueryFullProcessImageW.Call(h, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)))
	if ret != 0 && n > 0 {
		return syscall.UTF16ToString(buf[:n])
	}
	return ""
}

func queryStartTime(h uintptr) string {
	var creation, exit, kernel, user syscall.Filetime
	ret, _, _ := procGetProcessTimes.Call(
		h,
		uintptr(unsafe.Pointer(&creation)),
		uintptr(unsafe.Pointer(&exit)),
		uintptr(unsafe.Pointer(&kernel)),
		uintptr(unsafe.Pointer(&user)),
	)
	if ret == 0 {
		return ""
	}
	nsec := creation.Nanoseconds()
	if nsec <= 0 {
		return ""
	}
	return time.Unix(0, nsec).Local().Format(time.RFC3339)
}

func readCommandLineFromPEB(h uintptr) (string, bool) {
	var pbi processBasicInformation
	var retLen uint32
	status, _, _ := procNtQueryInformationProcess.Call(
		h,
		processBasicInformationClass,
		uintptr(unsafe.Pointer(&pbi)),
		unsafe.Sizeof(pbi),
		uintptr(unsafe.Pointer(&retLen)),
	)
	if status != 0 || pbi.PebBaseAddress == 0 {
		return "", true
	}

	// Only 64-bit PEB offsets are supported on windows/amd64.
	if unsafe.Sizeof(uintptr(0)) != 8 {
		return "", true
	}

	var paramsPtr uintptr
	if !readMemory(h, pbi.PebBaseAddress+pebOffsetProcessParameters, unsafe.Pointer(&paramsPtr), unsafe.Sizeof(paramsPtr)) {
		return "", true
	}
	if paramsPtr == 0 {
		return "", true
	}

	var cmdUS unicodeString
	if !readMemory(h, paramsPtr+processParamsOffsetCommandLine, unsafe.Pointer(&cmdUS), unsafe.Sizeof(cmdUS)) {
		return "", true
	}

	if cmdUS.Length == 0 || cmdUS.Buffer == 0 {
		return "", false
	}
	if cmdUS.Length%2 != 0 || uint32(cmdUS.Length) > maxCommandLineBytes {
		return "", true
	}

	buf := make([]uint16, cmdUS.Length/2)
	if !readMemory(h, cmdUS.Buffer, unsafe.Pointer(&buf[0]), uintptr(cmdUS.Length)) {
		return "", true
	}

	return syscall.UTF16ToString(buf), false
}

func readMemory(h uintptr, addr uintptr, dst unsafe.Pointer, size uintptr) bool {
	if h == 0 || addr == 0 || dst == nil || size == 0 {
		return false
	}
	var bytesRead uintptr
	ret, _, _ := procReadProcessMemory.Call(
		h,
		addr,
		uintptr(dst),
		size,
		uintptr(unsafe.Pointer(&bytesRead)),
	)
	return ret != 0 && bytesRead == size
}

func baseName(path string) string {
	idx := strings.LastIndexAny(path, `\/`)
	if idx >= 0 && idx+1 < len(path) {
		return path[idx+1:]
	}
	return path
}
