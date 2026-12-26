package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/atas/nazar/core/control"
)

// The links install makes in a bin folder (linkNames), for macOS, for Linux
// as the user and for Linux --system. What differs between them is which link
// targets count as nazar's own: ours judges a target string, never follows it.

// checkLinkSlot: path may be created or replaced only when nothing is there
// or it is a link whose target is ours. Anything else is the user's and is
// never touched; fix says what they can do about it.
func checkLinkSlot(path string, ours func(target string) bool, fix string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		if t, err := os.Readlink(path); err == nil && ours(t) {
			return nil
		}
	}
	return control.NewProblem(control.CodeError, "%s exists and is not a nazar link; %s", path, fix)
}

// claimLinks checks the slot of every link in dir and returns their paths.
// It writes nothing.
func claimLinks(dir string, ours func(target string) bool, fix string) ([]string, error) {
	links := []string{}
	for _, n := range linkNames {
		l := filepath.Join(dir, n)
		if err := checkLinkSlot(l, ours, fix); err != nil {
			return nil, err
		}
		links = append(links, l)
	}
	return links, nil
}

// relink points every link claimLinks returned at target, making their
// folder dir first; with no links it makes nothing.
func relink(dir string, links []string, target string) error {
	if len(links) > 0 {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	for _, l := range links {
		os.Remove(l) // checkLinkSlot allowed only a missing path or a nazar link
		if err := os.Symlink(target, l); err != nil {
			return err
		}
	}
	return nil
}

// removeIfPresent removes a file or a link; a missing one is fine.
func removeIfPresent(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// removeLink removes path when it is a link, and leaves anything else.
func removeLink(path string) error {
	if fi, err := os.Lstat(path); err != nil || fi.Mode()&fs.ModeSymlink == 0 {
		return nil
	}
	return os.Remove(path)
}

// removeLinks removes the links in dir whose target is ours and returns
// them. Anything else (the user's own files, foreign links) is left alone.
func removeLinks(dir string, ours func(target string) bool) []string {
	removed := []string{}
	for _, n := range linkNames {
		l := filepath.Join(dir, n)
		if t, err := os.Readlink(l); err == nil && ours(t) && os.Remove(l) == nil {
			removed = append(removed, l)
		}
	}
	return removed
}
