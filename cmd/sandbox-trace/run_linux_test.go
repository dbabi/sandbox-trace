package main

import (
	"strings"
	"testing"
)

func TestRunRejectsNegativeDuration(t *testing.T) {
	err := runCmd([]string{"-duration", "-1s", "--", "/bin/true"})
	if err == nil || !strings.Contains(err.Error(), "-duration") {
		t.Errorf("got %v, want a -duration error", err)
	}
}
