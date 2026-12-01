// SPDX-License-Identifier: MIT
package manager

import (
	"errors"
	"golang.org/x/sys/windows"
	"testing"
)

func TestPanelFallbackRequiresElevatedCaller(t *testing.T) {
	var unprivileged ManagerService
	if err := unprivileged.startPanelFallback(panelFallbackRequest{Name: "Trial"}); !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Fatal("unprivileged caller reached native fallback")
	}
}
