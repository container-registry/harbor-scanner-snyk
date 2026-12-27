// Package snyk gets the image for the Snyk CLI, runs the CLI, decides whether its output
// can become a report, and makes the report.
package snyk

import (
	"encoding/json"
	"errors"
	"slices"
)

// ScanError is the reason why a scan has no result.
type ScanError struct {
	Reason string // shown to the users of Harbor
	Err    error  // only for the log, can be nil
	// Temporary means that another attempt can help and that this one used up no
	// test of the Snyk plan.
	Temporary bool
}

func (e *ScanError) Error() string {
	if e.Err == nil {
		return e.Reason
	}
	return e.Reason + ": " + e.Err.Error()
}

func (e *ScanError) Unwrap() error { return e.Err }

// UserReason makes the reason the one that the queue shows; see queue.UserError.
func (e *ScanError) UserReason() string { return e.Reason }

// Retryable makes the queue try again after a temporary error; see queue.Scanner.
func (e *ScanError) Retryable() bool { return e.Temporary }

// Project is the result for the OS packages or for one application.
type Project struct {
	TargetFile      string // manifest of an application
	PackageManager  string
	Vulnerabilities []json.RawMessage
}

// Result is a complete result of `snyk container test --json`.
type Result struct {
	Project
	Applications []Project
}

// project is a Project as the CLI writes it. A pointer is nil if the key is
// missing or null.
type project struct {
	OK              *bool              `json:"ok"`
	Error           json.RawMessage    `json:"error"`
	TargetFile      string             `json:"targetFile"`
	PackageManager  string             `json:"packageManager"`
	Vulnerabilities *[]json.RawMessage `json:"vulnerabilities"`
}

// ParseResult returns the result in the output of the CLI for an image with the
// given OS. It does not need the exit code: only a complete JSON document with a
// result for each project counts. An unknown OS is an error. An image without a
// distribution needs at least one application in the result.
func ParseResult(output []byte, os OS) (*Result, error) {
	if os == (OS{}) {
		return nil, unknownOS()
	}
	var raw struct {
		project
		Applications []project `json:"applications"`
	}
	if err := json.Unmarshal(output, &raw); err != nil {
		return nil, incomplete(err)
	}
	base, err := raw.check()
	if err != nil {
		return nil, err
	}
	// Without a package database, the CLI sends an empty list and calls it "linux".
	switch {
	case os == noDistribution && base.PackageManager != "linux":
		return nil, unknownOS()
	case os == noDistribution && len(raw.Applications) == 0:
		return nil, &ScanError{Reason: "Snyk has no data for this kind of image"}
	case os != noDistribution && !slices.Contains([]string{"apk", "deb", "rpm"}, base.PackageManager):
		return nil, &ScanError{Reason: "Snyk found no operating system packages in the image"}
	}
	result := &Result{Project: base}
	for _, app := range raw.Applications {
		checked, err := app.check()
		if err != nil {
			return nil, err
		}
		result.Applications = append(result.Applications, checked)
	}
	return result, nil
}

func (p project) check() (Project, error) {
	switch {
	case p.Error != nil:
		return Project{}, &ScanError{Reason: "the Snyk CLI reported an error"}
	case p.OK == nil, p.Vulnerabilities == nil, p.PackageManager == "":
		return Project{}, incomplete(errors.New("a key is missing"))
	case !*p.OK && len(*p.Vulnerabilities) == 0:
		return Project{}, incomplete(errors.New("not ok, but no vulnerabilities"))
	}
	return Project{p.TargetFile, p.PackageManager, *p.Vulnerabilities}, nil
}

func unknownOS() error {
	return &ScanError{Reason: "the Linux distribution of the image is not known"}
}

func incomplete(err error) error {
	return &ScanError{Reason: "the Snyk CLI did not return a complete result", Err: err}
}
