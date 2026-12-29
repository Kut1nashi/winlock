package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/Kut1nashi/winlock/internal/model"
	"github.com/Kut1nashi/winlock/internal/procinfo"
)

const (
	ansiReset  = "\x1b[0m"
	ansiBold   = "\x1b[1m"
	ansiRed    = "\x1b[31m"
	ansiGreen  = "\x1b[32m"
	ansiYellow = "\x1b[33m"
	ansiCyan   = "\x1b[36m"
	ansiDim    = "\x1b[2m"
)

type styler struct {
	enabled bool
}

func (s styler) wrap(code, text string) string {
	if !s.enabled {
		return text
	}
	return code + text + ansiReset
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func writeWarnings(w io.Writer, warnings []string, st styler) {
	for _, warn := range warnings {
		fmt.Fprintf(w, "%s %s\n", st.wrap(ansiYellow, "warning:"), warn)
	}
}

func writeFileReport(w io.Writer, rep *model.Report, showTree bool, st styler) {
	if len(rep.FileLocks) == 0 {
		fmt.Fprintln(w, st.wrap(ansiGreen, "No file locks found."))
	} else {
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
			st.wrap(ansiBold, "PID"),
			st.wrap(ansiBold, "TYPE"),
			st.wrap(ansiBold, "NAME"),
			st.wrap(ansiBold, "APP / SERVICE"),
			st.wrap(ansiBold, "FILES"),
		)
		for _, e := range rep.FileLocks {
			app := e.AppName
			if e.ServiceShortName != "" {
				if app != "" {
					app += " (" + e.ServiceShortName + ")"
				} else {
					app = e.ServiceShortName
				}
			}
			fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\n",
				e.PID,
				e.AppType,
				e.Name,
				app,
				strings.Join(e.Files, ", "),
			)
		}
		_ = tw.Flush()

		for _, e := range rep.FileLocks {
			if e.ImagePath != "" {
				fmt.Fprintf(w, "  %s %s\n", st.wrap(ansiDim, fmt.Sprintf("[%d] path:", e.PID)), e.ImagePath)
			}
			if e.CommandLine != "" {
				fmt.Fprintf(w, "  %s %s\n", st.wrap(ansiDim, fmt.Sprintf("[%d] cmd:", e.PID)), e.CommandLine)
			} else if e.AccessLimited {
				fmt.Fprintf(w, "  %s %s\n", st.wrap(ansiDim, fmt.Sprintf("[%d] cmd:", e.PID)), st.wrap(ansiDim, "<access limited>"))
			}
			if showTree {
				fmt.Fprintf(w, "  %s %s\n", st.wrap(ansiCyan, fmt.Sprintf("[%d] tree:", e.PID)), procinfo.FormatTree(e.Ancestors, e.PID, e.Name))
			}
		}
	}

	writeKillActions(w, rep.KillActions, st)
	writeWarnings(w, rep.Warnings, st)
}

func writePortReport(w io.Writer, rep *model.Report, showTree bool, st styler) {
	if len(rep.PortLocks) == 0 {
		fmt.Fprintln(w, st.wrap(ansiGreen, "No matching port bindings found."))
	} else {
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
			st.wrap(ansiBold, "PROTO"),
			st.wrap(ansiBold, "LOCAL"),
			st.wrap(ansiBold, "STATE"),
			st.wrap(ansiBold, "PID"),
			st.wrap(ansiBold, "NAME"),
			st.wrap(ansiBold, "IMAGE"),
		)
		for _, e := range rep.PortLocks {
			local := formatAddrPort(e.LocalAddr, e.LocalPort)
			state := e.State
			if state == "" {
				state = "-"
			}
			img := e.ImagePath
			if img == "" && e.AccessLimited {
				img = "<access limited>"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\t%s\n",
				e.Protocol,
				local,
				state,
				e.PID,
				e.Name,
				img,
			)
		}
		_ = tw.Flush()

		if showTree {
			seen := make(map[uint32]bool)
			for _, e := range rep.PortLocks {
				if seen[e.PID] {
					continue
				}
				seen[e.PID] = true
				fmt.Fprintf(w, "  %s %s\n", st.wrap(ansiCyan, fmt.Sprintf("[%d] tree:", e.PID)), procinfo.FormatTree(e.Ancestors, e.PID, e.Name))
			}
		}
	}

	writeKillActions(w, rep.KillActions, st)
	writeWarnings(w, rep.Warnings, st)
}

func writeKillActions(w io.Writer, actions []model.KillAction, st styler) {
	if len(actions) == 0 {
		return
	}
	fmt.Fprintln(w)
	for _, a := range actions {
		color := ansiDim
		switch a.Status {
		case "killed":
			color = ansiGreen
		case "dry_run":
			color = ansiCyan
		case "skipped":
			color = ansiYellow
		case "failed":
			color = ansiRed
		}
		role := ""
		if a.Role == "descendant" {
			role = " (descendant)"
		}
		if a.Reason != "" {
			fmt.Fprintf(w, "%s PID %d (%s)%s: %s\n", st.wrap(color, "["+a.Status+"]"), a.PID, a.Name, role, a.Reason)
		} else {
			fmt.Fprintf(w, "%s PID %d (%s)%s\n", st.wrap(color, "["+a.Status+"]"), a.PID, a.Name, role)
		}
	}
}

func writeWatchResult(w io.Writer, res *model.WatchResult, st styler) {
	if res.Released {
		fmt.Fprintf(w, "%s Released after %s (%d poll(s)).\n", st.wrap(ansiGreen, "OK"), res.Elapsed, res.Polls)
	} else {
		fmt.Fprintf(w, "%s Timed out after %s (%d poll(s)); still held by PID(s): %v\n",
			st.wrap(ansiRed, "TIMEOUT"), res.Elapsed, res.Polls, res.LastPIDs)
	}
	writeWarnings(w, res.Warnings, st)
}

func formatAddrPort(addr string, port uint16) string {
	if strings.Contains(addr, ":") {
		return fmt.Sprintf("[%s]:%d", addr, port)
	}
	return fmt.Sprintf("%s:%d", addr, port)
}
