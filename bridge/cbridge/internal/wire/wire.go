// Package wire is the JSON documents that cross the C ABI
// (nazar_bridge.h) and their conversion to and from the platform types.
// cbridge speaks them to Swift; cfake answers with them in Swift's place.
package wire

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/atas/nazar/core/platform"
)

// Field names are part of the ABI and match
// macos/Sources/NazarPlatform/Wire.swift; the golden strings in cbridge's
// wire_test.go are the ones WireTests.swift encodes.

// Code is a platform.CodeIdentity.
type Code struct {
	Signed    bool   `json:"signed"`
	TeamID    string `json:"teamId"`
	SigningID string `json:"signingId"`
	Apple     bool   `json:"apple"`
	AdHoc     bool   `json:"adHoc"`
	CDHash    []byte `json:"cdhash"`
}

// Process is a platform.ProcessInfo.
type Process struct {
	PID              int      `json:"pid"`
	Generation       uint64   `json:"generation"`
	ParentPID        int      `json:"parentPid"`
	ParentGeneration uint64   `json:"parentGeneration"`
	UID              int      `json:"uid"`
	StartMicros      int64    `json:"startMicros"`
	Path             string   `json:"path"`
	Args             []string `json:"args"`
	Cwd              string   `json:"cwd"`
	Code             Code     `json:"code"`
	Comm             string   `json:"comm"`
}

// App is a platform.AppInfo.
type App struct {
	PID        int    `json:"pid"`
	Generation uint64 `json:"generation"`
	BundleID   string `json:"bundleId"`
	Name       string `json:"name"`
	Code       Code   `json:"code"`
}

// Bundle is a platform.AppBundle.
type Bundle struct {
	BundleID string `json:"bundleId"`
	Path     string `json:"path"`
	Code     Code   `json:"code"`
}

// Prompt is a platform.Prompt.
type Prompt struct {
	Title         string   `json:"title"`
	Lines         []string `json:"lines"`
	CommandLine   int      `json:"commandLine"`
	Unknown       bool     `json:"unknown"`
	Reason        string   `json:"reason"`
	TimeoutMillis int64    `json:"timeoutMillis"`
}

// Warning is a platform.Warning.
type Warning struct {
	ID            string   `json:"id"`
	Title         string   `json:"title"`
	Lines         []string `json:"lines"`
	CommandLine   int      `json:"commandLine"`
	Count         int      `json:"count"`
	SuggestedRule string   `json:"suggestedRule"`
}

// MaxDocument bounds every JSON document Go accepts from Swift.
const MaxDocument = 4 << 20

// DecodeStrict decodes exactly one JSON document into v: unknown fields,
// trailing data and oversized documents are errors.
func DecodeStrict(b []byte, v any) error {
	if len(b) > MaxDocument {
		return errors.New("cbridge: document too large")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("cbridge: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("cbridge: trailing data after the document")
	}
	return nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func CodeOf(c platform.CodeIdentity) Code {
	h := c.CDHash
	if h == nil {
		h = []byte{}
	}
	return Code{Signed: c.Signed, TeamID: c.TeamID, SigningID: c.SigningID, Apple: c.Apple, AdHoc: c.AdHoc, CDHash: h}
}

func (w Code) Identity() platform.CodeIdentity {
	return platform.CodeIdentity{Signed: w.Signed, TeamID: w.TeamID, SigningID: w.SigningID, Apple: w.Apple, AdHoc: w.AdHoc, CDHash: w.CDHash}
}

func ProcessOf(p platform.ProcessInfo) Process {
	return Process{PID: p.Ref.PID, Generation: p.Ref.Generation, ParentPID: p.Parent.PID, ParentGeneration: p.Parent.Generation,
		UID: p.UID, StartMicros: p.StartTime.UnixMicro(), Path: p.Path, Args: nonNil(p.Args), Cwd: p.Cwd, Code: CodeOf(p.Code),
		Comm: p.Comm}
}

func (w Process) Info() platform.ProcessInfo {
	return platform.ProcessInfo{
		Ref:       platform.ProcessRef{PID: w.PID, Generation: w.Generation},
		Parent:    platform.ProcessRef{PID: w.ParentPID, Generation: w.ParentGeneration},
		UID:       w.UID,
		StartTime: time.UnixMicro(w.StartMicros),
		Path:      w.Path, Args: w.Args, Cwd: w.Cwd, Code: w.Code.Identity(), Comm: w.Comm,
	}
}

func PromptOf(p platform.Prompt) Prompt {
	return Prompt{Title: p.Title, Lines: nonNil(p.Lines), CommandLine: commandIndex(p.CommandLine, p.Lines), Unknown: p.Unknown, Reason: p.Reason, TimeoutMillis: p.Timeout.Milliseconds()}
}

func (w Prompt) Platform() platform.Prompt {
	return platform.Prompt{Title: w.Title, Lines: w.Lines, CommandLine: w.CommandLine, Unknown: w.Unknown, Reason: w.Reason, Timeout: time.Duration(w.TimeoutMillis) * time.Millisecond}
}

func WarningOf(w platform.Warning) Warning {
	return Warning{ID: w.ID, Title: w.Title, Lines: nonNil(w.Lines), CommandLine: commandIndex(w.CommandLine, w.Lines), Count: w.Count, SuggestedRule: w.SuggestedRule}
}

func (w Warning) Platform() platform.Warning {
	return platform.Warning{ID: w.ID, Title: w.Title, Lines: w.Lines, CommandLine: w.CommandLine, Count: w.Count, SuggestedRule: w.SuggestedRule}
}

func AppOf(a platform.AppInfo) App {
	return App{PID: a.Ref.PID, Generation: a.Ref.Generation, BundleID: a.BundleID, Name: a.Name, Code: CodeOf(a.Code)}
}

// Info is the app, and false for a record without a full ref or a bundle
// id: such a record names no app.
func (w App) Info() (platform.AppInfo, bool) {
	if w.PID <= 0 || w.Generation == 0 || w.BundleID == "" {
		return platform.AppInfo{}, false
	}
	return platform.AppInfo{Ref: platform.ProcessRef{PID: w.PID, Generation: w.Generation}, BundleID: w.BundleID, Name: w.Name, Code: w.Code.Identity()}, true
}

func BundleOf(b platform.AppBundle) Bundle {
	return Bundle{BundleID: b.BundleID, Path: b.Path, Code: CodeOf(b.Code)}
}

func (w Bundle) Platform() platform.AppBundle {
	return platform.AppBundle{BundleID: w.BundleID, Path: w.Path, Code: w.Code.Identity()}
}

// commandIndex is n when it is the 1-based number of one of lines, else
// 0 (none): the platform never gets a line number outside the lines it
// was sent.
func commandIndex(n int, lines []string) int {
	if n < 1 || n > len(lines) {
		return 0
	}
	return n
}
