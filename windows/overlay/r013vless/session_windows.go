// SPDX-License-Identifier: MIT
package r013vless

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"embed"
	"errors"
	"fmt"
	"golang.org/x/sys/windows"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed payload/*
var payload embed.FS

type Session struct {
	input io.WriteCloser
	once  sync.Once
	Done  <-chan struct{}
}

func (s *Session) Stop() { s.once.Do(func() { s.input.Close() }) }

func privateDir() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	installed, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return "", err
	}
	dir := filepath.Join(installed, "VPN013 WG")
	real, err := filepath.EvalSymlinks(filepath.Dir(exe))
	if err != nil || !strings.EqualFold(real, dir) {
		return "", errors.New("Для подключения установите VPN013 через установщик Windows.")
	}
	return dir, nil
}
func placeCore(dir string) (string, func(), error) {
	tmp, err := os.MkdirTemp(dir, ".vless-")
	if err != nil {
		return "", nil, err
	}
	helper := filepath.Join(tmp, "VPN013Engine.exe")
	driver := filepath.Join(tmp, "wintun.dll")
	cleanup := func() { os.Remove(helper); os.Remove(driver); os.Remove(tmp) }
	f, err := payload.Open("payload/VPN013Engine.exe")
	if err != nil {
		cleanup()
		return "", nil, errors.New("В сборке отсутствует движок VLESS.")
	}
	defer f.Close()
	dst, err := os.OpenFile(helper, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
	if err != nil {
		cleanup()
		return "", nil, err
	}
	_, err = io.Copy(dst, f)
	closeErr := dst.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		cleanup()
		return "", nil, err
	}
	dll, err := os.ReadFile(filepath.Join(dir, "wintun.dll"))
	if err != nil {
		cleanup()
		return "", nil, err
	}
	if fmt.Sprintf("%x", sha256.Sum256(dll)) != "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce" {
		cleanup()
		return "", nil, errors.New("Драйвер Wintun не прошёл проверку.")
	}
	if err = os.WriteFile(driver, dll, 0600); err != nil {
		cleanup()
		return "", nil, err
	}
	return helper, cleanup, nil
}

// A supported legacy protocol can emit a deprecation notice before startup
// completes. Only the exact control frames sent by VPN013Engine report its state.
func readCoreReady(stdout io.Reader) bool {
	scanner := bufio.NewScanner(stdout)
	for scanner.Scan() {
		switch {
		case bytes.Equal(scanner.Bytes(), []byte("ready")):
			return true
		case bytes.Equal(scanner.Bytes(), []byte("failed")):
			return false
		}
	}
	return false
}

func Start(p Profile) (*Session, error) {
	dir, err := privateDir()
	if err != nil {
		return nil, err
	}
	config, err := Config(p)
	if err != nil {
		return nil, err
	}
	defer clear(config)
	helper, cleanup, err := placeCore(dir)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(helper)
	cmd.Dir = filepath.Dir(helper)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	input, err := cmd.StdinPipe()
	if err != nil {
		cleanup()
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		input.Close()
		cleanup()
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		input.Close()
		out.Close()
		cleanup()
		return nil, err
	}
	done := make(chan struct{})
	ready := make(chan bool, 1)
	session := &Session{input: input, Done: done}
	go func() {
		ok := readCoreReady(out)
		ready <- ok
		if !ok {
			session.Stop()
		}
		io.Copy(io.Discard, out)
		cmd.Wait()
		session.Stop()
		cleanup()
		close(done)
	}()
	if _, err = input.Write(append(config, '\n')); err != nil {
		session.Stop()
		return nil, err
	}
	select {
	case ok := <-ready:
		if ok {
			return session, nil
		}
	case <-time.After(25 * time.Second):
	}
	session.Stop()
	return nil, errors.New("Движок не смог запустить туннель VLESS. Проверьте драйвер, права и параметры профиля.")
}
