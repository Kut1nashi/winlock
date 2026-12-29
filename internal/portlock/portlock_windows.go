//go:build windows

package portlock

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"github.com/Kut1nashi/winlock/internal/model"
	"github.com/Kut1nashi/winlock/internal/procinfo"
)

const (
	afInet  = 2
	afInet6 = 23

	tcpTableOwnerPIDAll = 5
	udpTableOwnerPID    = 1

	errorSuccess            = 0
	errorInsufficientBuffer = 122

	maxTableRetries = 6
)

var (
	modIPHlpAPI = syscall.NewLazyDLL("iphlpapi.dll")

	procGetExtendedTCPTable = modIPHlpAPI.NewProc("GetExtendedTcpTable")
	procGetExtendedUDPTable = modIPHlpAPI.NewProc("GetExtendedUdpTable")
)

type mibTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPID  uint32
}

type mibTCP6RowOwnerPID struct {
	LocalAddr     [16]byte
	LocalScopeID  uint32
	LocalPort     uint32
	RemoteAddr    [16]byte
	RemoteScopeID uint32
	RemotePort    uint32
	State         uint32
	OwningPID     uint32
}

type mibUDPRowOwnerPID struct {
	LocalAddr uint32
	LocalPort uint32
	OwningPID uint32
}

type mibUDP6RowOwnerPID struct {
	LocalAddr    [16]byte
	LocalScopeID uint32
	LocalPort    uint32
	OwningPID    uint32
}

// Protocol selects which transport protocols to inspect.
type Protocol string

const (
	ProtoAll Protocol = "all"
	ProtoTCP Protocol = "tcp"
	ProtoUDP Protocol = "udp"
)

// QueryOptions configures port lookup filters and enrichment.
type QueryOptions struct {
	Protocol    Protocol
	ListenOnly  bool
	IncludeTree bool
}

// QueryResult holds matched socket entries and non-fatal warnings.
type QueryResult struct {
	Entries  []model.PortLockEntry
	Warnings []string
}

// ParsePortSpecs parses port numbers and ranges (e.g. "3000", "8000-8010") into a sorted, deduplicated slice.
func ParsePortSpecs(args []string) ([]uint16, error) {
	if len(args) == 0 {
		return nil, fmt.Errorf("at least one port or port range is required")
	}

	seen := make(map[uint16]bool)
	for _, raw := range args {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "-") {
			parts := strings.SplitN(s, "-", 2)
			start, err := parsePortNumber(parts[0])
			if err != nil {
				return nil, fmt.Errorf("invalid range start in %q: %w", raw, err)
			}
			end, err := parsePortNumber(parts[1])
			if err != nil {
				return nil, fmt.Errorf("invalid range end in %q: %w", raw, err)
			}
			if start > end {
				return nil, fmt.Errorf("invalid port range %q: start (%d) > end (%d)", raw, start, end)
			}
			for p := int(start); p <= int(end); p++ {
				seen[uint16(p)] = true
			}
		} else {
			p, err := parsePortNumber(s)
			if err != nil {
				return nil, fmt.Errorf("invalid port %q: %w", raw, err)
			}
			seen[p] = true
		}
	}

	if len(seen) == 0 {
		return nil, fmt.Errorf("no valid ports specified")
	}

	out := make([]uint16, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

func parsePortNumber(s string) (uint16, error) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return 0, fmt.Errorf("not a valid integer")
	}
	if n < 1 || n > 65535 {
		return 0, fmt.Errorf("port must be in range 1..65535")
	}
	return uint16(n), nil
}

// ParseProtocol validates and normalizes a protocol flag string.
func ParseProtocol(s string) (Protocol, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "all":
		return ProtoAll, nil
	case "tcp":
		return ProtoTCP, nil
	case "udp":
		return ProtoUDP, nil
	default:
		return "", fmt.Errorf("unsupported protocol %q (expected all, tcp, or udp)", s)
	}
}

// QueryPorts queries IPv4/IPv6 TCP and UDP tables directly via iphlpapi.dll.
func QueryPorts(ports []uint16, opts QueryOptions) (*QueryResult, error) {
	if len(ports) == 0 {
		return &QueryResult{}, nil
	}
	proto := opts.Protocol
	if proto == "" {
		proto = ProtoAll
	}

	portSet := make(map[uint16]bool, len(ports))
	for _, p := range ports {
		portSet[p] = true
	}

	var entries []model.PortLockEntry
	var warnings []string

	if proto == ProtoAll || proto == ProtoTCP {
		v4, err := queryTCP4(portSet, opts.ListenOnly)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("TCPv4 table query failed: %v", err))
		} else {
			entries = append(entries, v4...)
		}

		v6, err := queryTCP6(portSet, opts.ListenOnly)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("TCPv6 table query failed: %v", err))
		} else {
			entries = append(entries, v6...)
		}
	}

	if proto == ProtoAll || proto == ProtoUDP {
		v4, err := queryUDP4(portSet)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("UDPv4 table query failed: %v", err))
		} else {
			entries = append(entries, v4...)
		}

		v6, err := queryUDP6(portSet)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("UDPv6 table query failed: %v", err))
		} else {
			entries = append(entries, v6...)
		}
	}

	if len(entries) == 0 {
		return &QueryResult{Warnings: warnings}, nil
	}

	snap, snapErr := procinfo.Capture()
	if snapErr != nil {
		warnings = append(warnings, fmt.Sprintf("process snapshot warning: %v", snapErr))
	}

	detailCache := make(map[uint32]model.ProcessDetail, len(entries))
	for i := range entries {
		pid := entries[i].PID
		detail, ok := detailCache[pid]
		if !ok {
			detail = snap.Detail(pid, opts.IncludeTree)
			detailCache[pid] = detail
		}
		entries[i].ParentPID = detail.ParentPID
		entries[i].Name = detail.Name
		entries[i].ImagePath = detail.ImagePath
		entries[i].CommandLine = detail.CommandLine
		entries[i].StartTime = detail.StartTime
		entries[i].AccessLimited = detail.AccessLimited
		entries[i].Ancestors = detail.Ancestors
	}

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].LocalPort != entries[j].LocalPort {
			return entries[i].LocalPort < entries[j].LocalPort
		}
		if entries[i].Protocol != entries[j].Protocol {
			return entries[i].Protocol < entries[j].Protocol
		}
		if entries[i].State != entries[j].State {
			return entries[i].State < entries[j].State
		}
		if entries[i].PID != entries[j].PID {
			return entries[i].PID < entries[j].PID
		}
		return entries[i].LocalAddr < entries[j].LocalAddr
	})

	return &QueryResult{
		Entries:  entries,
		Warnings: warnings,
	}, nil
}

func queryTCP4(portSet map[uint16]bool, listenOnly bool) ([]model.PortLockEntry, error) {
	buf, err := fetchTable(procGetExtendedTCPTable, afInet, tcpTableOwnerPIDAll)
	if err != nil {
		return nil, err
	}
	if len(buf) < 4 {
		return nil, nil
	}

	count := *(*uint32)(unsafe.Pointer(&buf[0]))
	rowSize := int(unsafe.Sizeof(mibTCPRowOwnerPID{}))
	if 4+int(count)*rowSize > len(buf) {
		count = uint32((len(buf) - 4) / rowSize)
	}
	if count == 0 {
		return nil, nil
	}

	rows := unsafe.Slice((*mibTCPRowOwnerPID)(unsafe.Pointer(&buf[4])), count)
	var out []model.PortLockEntry
	for _, r := range rows {
		localPort := ntohs(r.LocalPort)
		if !portSet[localPort] {
			continue
		}
		state := tcpStateString(r.State)
		if listenOnly && state != "LISTEN" {
			continue
		}
		out = append(out, model.PortLockEntry{
			Protocol:   "TCP",
			LocalAddr:  ipv4String(r.LocalAddr),
			LocalPort:  localPort,
			RemoteAddr: ipv4String(r.RemoteAddr),
			RemotePort: ntohs(r.RemotePort),
			State:      state,
			PID:        r.OwningPID,
		})
	}
	return out, nil
}

func queryTCP6(portSet map[uint16]bool, listenOnly bool) ([]model.PortLockEntry, error) {
	buf, err := fetchTable(procGetExtendedTCPTable, afInet6, tcpTableOwnerPIDAll)
	if err != nil {
		return nil, err
	}
	if len(buf) < 4 {
		return nil, nil
	}

	count := *(*uint32)(unsafe.Pointer(&buf[0]))
	rowSize := int(unsafe.Sizeof(mibTCP6RowOwnerPID{}))
	if 4+int(count)*rowSize > len(buf) {
		count = uint32((len(buf) - 4) / rowSize)
	}
	if count == 0 {
		return nil, nil
	}

	rows := unsafe.Slice((*mibTCP6RowOwnerPID)(unsafe.Pointer(&buf[4])), count)
	var out []model.PortLockEntry
	for _, r := range rows {
		localPort := ntohs(r.LocalPort)
		if !portSet[localPort] {
			continue
		}
		state := tcpStateString(r.State)
		if listenOnly && state != "LISTEN" {
			continue
		}
		out = append(out, model.PortLockEntry{
			Protocol:   "TCP6",
			LocalAddr:  netip.AddrFrom16(r.LocalAddr).String(),
			LocalPort:  localPort,
			RemoteAddr: netip.AddrFrom16(r.RemoteAddr).String(),
			RemotePort: ntohs(r.RemotePort),
			State:      state,
			PID:        r.OwningPID,
		})
	}
	return out, nil
}

func queryUDP4(portSet map[uint16]bool) ([]model.PortLockEntry, error) {
	buf, err := fetchTable(procGetExtendedUDPTable, afInet, udpTableOwnerPID)
	if err != nil {
		return nil, err
	}
	if len(buf) < 4 {
		return nil, nil
	}

	count := *(*uint32)(unsafe.Pointer(&buf[0]))
	rowSize := int(unsafe.Sizeof(mibUDPRowOwnerPID{}))
	if 4+int(count)*rowSize > len(buf) {
		count = uint32((len(buf) - 4) / rowSize)
	}
	if count == 0 {
		return nil, nil
	}

	rows := unsafe.Slice((*mibUDPRowOwnerPID)(unsafe.Pointer(&buf[4])), count)
	var out []model.PortLockEntry
	for _, r := range rows {
		localPort := ntohs(r.LocalPort)
		if !portSet[localPort] {
			continue
		}
		out = append(out, model.PortLockEntry{
			Protocol:  "UDP",
			LocalAddr: ipv4String(r.LocalAddr),
			LocalPort: localPort,
			State:     "UNCONN",
			PID:       r.OwningPID,
		})
	}
	return out, nil
}

func queryUDP6(portSet map[uint16]bool) ([]model.PortLockEntry, error) {
	buf, err := fetchTable(procGetExtendedUDPTable, afInet6, udpTableOwnerPID)
	if err != nil {
		return nil, err
	}
	if len(buf) < 4 {
		return nil, nil
	}

	count := *(*uint32)(unsafe.Pointer(&buf[0]))
	rowSize := int(unsafe.Sizeof(mibUDP6RowOwnerPID{}))
	if 4+int(count)*rowSize > len(buf) {
		count = uint32((len(buf) - 4) / rowSize)
	}
	if count == 0 {
		return nil, nil
	}

	rows := unsafe.Slice((*mibUDP6RowOwnerPID)(unsafe.Pointer(&buf[4])), count)
	var out []model.PortLockEntry
	for _, r := range rows {
		localPort := ntohs(r.LocalPort)
		if !portSet[localPort] {
			continue
		}
		out = append(out, model.PortLockEntry{
			Protocol:  "UDP6",
			LocalAddr: netip.AddrFrom16(r.LocalAddr).String(),
			LocalPort: localPort,
			State:     "UNCONN",
			PID:       r.OwningPID,
		})
	}
	return out, nil
}

func fetchTable(proc *syscall.LazyProc, af uint32, tableClass uint32) ([]byte, error) {
	var size uint32
	r1, _, _ := proc.Call(0, uintptr(unsafe.Pointer(&size)), 1, uintptr(af), uintptr(tableClass), 0)
	if r1 == errorSuccess && size == 0 {
		return nil, nil
	}
	if r1 != errorInsufficientBuffer && r1 != errorSuccess {
		return nil, fmt.Errorf("size probe failed with Win32 error %d", r1)
	}

	for attempt := 0; attempt < maxTableRetries; attempt++ {
		if size == 0 {
			return nil, nil
		}
		// Allocate a small headroom to avoid unnecessary retries on busy hosts.
		alloc := size + 1024
		buf := make([]byte, alloc)
		size = alloc
		r1, _, _ := proc.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			1,
			uintptr(af),
			uintptr(tableClass),
			0,
		)
		if r1 == errorSuccess {
			if int(size) > len(buf) {
				size = uint32(len(buf))
			}
			return buf[:size], nil
		}
		if r1 == errorInsufficientBuffer {
			continue
		}
		return nil, fmt.Errorf("table fetch failed with Win32 error %d", r1)
	}

	return nil, fmt.Errorf("table fetch kept returning ERROR_INSUFFICIENT_BUFFER after %d retries", maxTableRetries)
}

// ntohs converts a 16-bit big-endian network port stored in the low 16 bits of raw to host order.
func ntohs(raw uint32) uint16 {
	return uint16(((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF))
}

func ipv4String(addr uint32) string {
	return netip.AddrFrom4([4]byte{
		byte(addr),
		byte(addr >> 8),
		byte(addr >> 16),
		byte(addr >> 24),
	}).String()
}

func tcpStateString(state uint32) string {
	switch state {
	case 1:
		return "CLOSED"
	case 2:
		return "LISTEN"
	case 3:
		return "SYN_SENT"
	case 4:
		return "SYN_RCVD"
	case 5:
		return "ESTABLISHED"
	case 6:
		return "FIN_WAIT1"
	case 7:
		return "FIN_WAIT2"
	case 8:
		return "CLOSE_WAIT"
	case 9:
		return "CLOSING"
	case 10:
		return "LAST_ACK"
	case 11:
		return "TIME_WAIT"
	case 12:
		return "DELETE_TCB"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", state)
	}
}
