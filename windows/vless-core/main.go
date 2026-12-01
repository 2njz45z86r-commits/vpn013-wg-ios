// SPDX-License-Identifier: MIT
// The parent supplies one generated JSON document. Closing its pipe stops the TUN.
package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/main/distro/all"
	"golang.org/x/sys/windows"
)

func run() error {
	if err := windows.SetDefaultDllDirectories(windows.LOAD_LIBRARY_SEARCH_SYSTEM32 | windows.LOAD_LIBRARY_SEARCH_APPLICATION_DIR); err != nil {
		return err
	}
	name, _ := windows.UTF16PtrFromString("Global\\VPN013-VLESS-Tunnel")
	handle, err := windows.CreateMutex(nil, false, name)
	if handle != 0 {
		defer windows.CloseHandle(handle)
	}
	if err != nil {
		return err
	}
	input := bufio.NewReaderSize(os.Stdin, 65536)
	data, err := input.ReadSlice('\n')
	if err != nil || len(data) < 3 {
		return fmt.Errorf("invalid input")
	}
	// Drain the pipe while the adapter initializes. A parent crash also releases it.
	owned := bytes.Clone(bytes.TrimSpace(data))
	clear(data)
	stopped := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, input); close(stopped) }()
	instance, err := core.StartInstance("json", owned)
	clear(owned)
	if err != nil {
		return err
	}
	defer instance.Close()
	select {
	case <-stopped:
		return nil
	default:
	}
	if _, err := fmt.Fprintln(os.Stdout, "ready"); err != nil {
		return err
	}
	<-stopped
	return nil
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stdout, "failed")
		time.Sleep(10 * time.Millisecond)
		os.Exit(1)
	}
}
