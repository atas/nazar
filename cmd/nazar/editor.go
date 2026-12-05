package main

import (
	"os"
	"os/exec"
	"strings"
)

// editorCommand is how the editor is run on path: $VISUAL, else $EDITOR,
// else vi, by the shell, so a value with flags (`code -w`) works.
func editorCommand(getenv func(string) string, path string) []string {
	ed := "vi"
	for _, k := range []string{"VISUAL", "EDITOR"} {
		if v := strings.TrimSpace(getenv(k)); v != "" {
			ed = v
			break
		}
	}
	return []string{"/bin/sh", "-c", ed + ` "$1"`, "sh", path}
}

// runEditor runs the editor on path at this terminal and waits for it.
func (a *app) runEditor(path string) error {
	argv := editorCommand(a.getenv, path)
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}
