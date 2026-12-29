//go:build windows

package portlock

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"
)

func TestStructLayouts(t *testing.T) {
	if got := unsafe.Sizeof(mibTCPRowOwnerPID{}); got != 24 {
		t.Fatalf("sizeof(mibTCPRowOwnerPID)=%d, want 24", got)
	}
	if got := unsafe.Sizeof(mibTCP6RowOwnerPID{}); got != 56 {
		t.Fatalf("sizeof(mibTCP6RowOwnerPID)=%d, want 56", got)
	}
	if got := unsafe.Sizeof(mibUDPRowOwnerPID{}); got != 12 {
		t.Fatalf("sizeof(mibUDPRowOwnerPID)=%d, want 12", got)
	}
	if got := unsafe.Sizeof(mibUDP6RowOwnerPID{}); got != 28 {
		t.Fatalf("sizeof(mibUDP6RowOwnerPID)=%d, want 28", got)
	}
}

func TestParsePortSpecsAndNtohs(t *testing.T) {
	ports, err := ParsePortSpecs([]string{"8080", "3000", "8000-8002", "8001"})
	if err != nil {
		t.Fatalf("ParsePortSpecs failed: %v", err)
	}
	want := []uint16{3000, 8000, 8001, 8002, 8080}
	if len(ports) != len(want) {
		t.Fatalf("got %v, want %v", ports, want)
	}
	for i := range want {
		if ports[i] != want[i] {
			t.Fatalf("got %v, want %v", ports, want)
		}
	}

	if _, err := ParsePortSpecs([]string{"0"}); err == nil {
		t.Fatal("expected error for port 0")
	}
	if _, err := ParsePortSpecs([]string{"9000-8000"}); err == nil {
		t.Fatal("expected error for inverted range")
	}

	// Port 8080 = 0x1F90 -> network byte order stored in low 16 bits is 0x901F.
	if got := ntohs(0x0000901F); got != 8080 {
		t.Fatalf("ntohs(0x901F)=%d, want 8080", got)
	}
}

func TestHelperPortListener(t *testing.T) {
	if os.Getenv("WINLOCK_TEST_PORT_HELPER") != "1" {
		return
	}

	ln4, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintf(os.Stderr, "tcp4 listen: %v\n", err)
		os.Exit(2)
	}
	defer ln4.Close()

	ln6, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		fmt.Fprintf(os.Stderr, "tcp6 listen: %v\n", err)
		os.Exit(2)
	}
	defer ln6.Close()

	udp4, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintf(os.Stderr, "udp4 listen: %v\n", err)
		os.Exit(2)
	}
	defer udp4.Close()

	p4 := ln4.Addr().(*net.TCPAddr).Port
	p6 := ln6.Addr().(*net.TCPAddr).Port
	pu := udp4.LocalAddr().(*net.UDPAddr).Port
	fmt.Printf("READY %d %d %d\n", p4, p6, pu)

	time.Sleep(60 * time.Second)
}

func TestQueryPortsRealSockets(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperPortListener$")
	cmd.Env = append(os.Environ(), "WINLOCK_TEST_PORT_HELPER=1")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe failed: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper failed: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()

	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatalf("read READY failed: %v", err)
	}
	fields := strings.Fields(line)
	if len(fields) != 4 || fields[0] != "READY" {
		t.Fatalf("unexpected helper output: %q", line)
	}
	p4, _ := strconv.Atoi(fields[1])
	p6, _ := strconv.Atoi(fields[2])
	pu, _ := strconv.Atoi(fields[3])
	helperPID := uint32(cmd.Process.Pid)

	res, err := QueryPorts([]uint16{uint16(p4), uint16(p6), uint16(pu)}, QueryOptions{
		Protocol:    ProtoAll,
		IncludeTree: true,
	})
	if err != nil {
		t.Fatalf("QueryPorts failed: %v", err)
	}

	var gotTCP4, gotTCP6, gotUDP4 bool
	for _, e := range res.Entries {
		if e.PID != helperPID {
			continue
		}
		if e.Protocol == "TCP" && e.LocalPort == uint16(p4) && e.State == "LISTEN" {
			gotTCP4 = true
		}
		if e.Protocol == "TCP6" && e.LocalPort == uint16(p6) && e.State == "LISTEN" {
			gotTCP6 = true
		}
		if e.Protocol == "UDP" && e.LocalPort == uint16(pu) {
			gotUDP4 = true
		}
	}

	if !gotTCP4 || !gotTCP6 || !gotUDP4 {
		t.Fatalf("missing expected listeners (tcp4=%v, tcp6=%v, udp4=%v); entries=%+v warnings=%v",
			gotTCP4, gotTCP6, gotUDP4, res.Entries, res.Warnings)
	}
}
