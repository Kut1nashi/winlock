package model

// Ancestor represents one process in an ancestor chain.
type Ancestor struct {
	PID  uint32 `json:"pid"`
	Name string `json:"name"`
}

// ProcessDetail holds enriched metadata for a Windows process.
type ProcessDetail struct {
	PID           uint32     `json:"pid"`
	ParentPID     uint32     `json:"parent_pid"`
	Name          string     `json:"name"`
	ImagePath     string     `json:"image_path,omitempty"`
	CommandLine   string     `json:"command_line,omitempty"`
	StartTime     string     `json:"start_time,omitempty"`
	AccessLimited bool       `json:"access_limited,omitempty"`
	Ancestors     []Ancestor `json:"ancestors,omitempty"`
}

// FileLockEntry represents a process holding a lock on one or more queried paths.
type FileLockEntry struct {
	PID              uint32     `json:"pid"`
	ParentPID        uint32     `json:"parent_pid,omitempty"`
	Name             string     `json:"name"`
	AppName          string     `json:"app_name,omitempty"`
	ServiceShortName string     `json:"service_short_name,omitempty"`
	AppType          string     `json:"app_type"`
	ImagePath        string     `json:"image_path,omitempty"`
	CommandLine      string     `json:"command_line,omitempty"`
	StartTime        string     `json:"start_time,omitempty"`
	AccessLimited    bool       `json:"access_limited,omitempty"`
	SessionID        uint32     `json:"session_id"`
	Restartable      bool       `json:"restartable"`
	Files            []string   `json:"files"`
	Ancestors        []Ancestor `json:"ancestors,omitempty"`
}

// PortLockEntry represents a TCP or UDP socket binding matching a port query.
type PortLockEntry struct {
	Protocol      string     `json:"protocol"`
	LocalAddr     string     `json:"local_addr"`
	LocalPort     uint16     `json:"local_port"`
	RemoteAddr    string     `json:"remote_addr,omitempty"`
	RemotePort    uint16     `json:"remote_port,omitempty"`
	State         string     `json:"state,omitempty"`
	PID           uint32     `json:"pid"`
	ParentPID     uint32     `json:"parent_pid,omitempty"`
	Name          string     `json:"name"`
	ImagePath     string     `json:"image_path,omitempty"`
	CommandLine   string     `json:"command_line,omitempty"`
	StartTime     string     `json:"start_time,omitempty"`
	AccessLimited bool       `json:"access_limited,omitempty"`
	Ancestors     []Ancestor `json:"ancestors,omitempty"`
}

// KillAction describes the outcome or planned action for one target PID.
type KillAction struct {
	PID    uint32 `json:"pid"`
	Name   string `json:"name"`
	Role   string `json:"role,omitempty"` // "target" or "descendant"
	Status string `json:"status"`         // "killed", "dry_run", "skipped", "failed"
	Reason string `json:"reason,omitempty"`
}

// Report is the unified JSON output envelope for file and port queries.
type Report struct {
	Command     string          `json:"command"`
	Targets     []string        `json:"targets,omitempty"`
	Ports       []uint16        `json:"ports,omitempty"`
	FileLocks   []FileLockEntry `json:"file_locks,omitempty"`
	PortLocks   []PortLockEntry `json:"port_locks,omitempty"`
	Warnings    []string        `json:"warnings,omitempty"`
	KillActions []KillAction    `json:"kill_actions,omitempty"`
}

// WatchResult is the JSON output envelope for watch subcommands.
type WatchResult struct {
	Command  string   `json:"command"`
	Targets  []string `json:"targets,omitempty"`
	Ports    []uint16 `json:"ports,omitempty"`
	Released bool     `json:"released"`
	Elapsed  string   `json:"elapsed"`
	Polls    int      `json:"polls"`
	LastPIDs []uint32 `json:"last_pids,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}
