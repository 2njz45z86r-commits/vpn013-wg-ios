// SPDX-License-Identifier: MIT
package manager

import (
	"encoding/hex"
	"errors"
	"github.com/amnezia-vpn/amneziawg-windows-client/r013"
	"github.com/amnezia-vpn/amneziawg-windows-client/r013routing"
	"github.com/amnezia-vpn/amneziawg-windows/v3/conf"
	"golang.org/x/sys/windows"
)

// Unlike a manual Start, this operation cannot displace another tunnel. It runs
// an existing config with matching routing in a demand-start, temporary service.
type panelFallbackRequest struct {
	Name     string
	Standard bool
	Expected [32]byte
}

func (s *ManagerService) startPanelFallback(request panelFallbackRequest) error {
	name := request.Name
	if s.elevatedToken == 0 {
		return windows.ERROR_ACCESS_DENIED
	}
	if name == r013.AutoName || !conf.TunnelNameIsValid(name) {
		return errors.New("ineligible fallback profile")
	}
	autoControl.Lock()
	defer autoControl.Unlock()
	if r013Applying.Load() || s.GlobalState() != TunnelStopped {
		return errors.New("VPN state changed")
	}
	c, err := conf.LoadFromName(name)
	if err != nil {
		return err
	}
	policies, err := r013routing.LoadServicePolicies()
	if err != nil {
		return err
	}
	scope, ok := r013routing.NativePanelScope(c, policies)
	expected := hex.EncodeToString(request.Expected[:])
	if !ok || scope.Fingerprint() != expected || request.Standard && !scope.CanRunStandard() {
		return errors.New("incompatible routing policy")
	}
	path, err := c.Path()
	if err != nil {
		return err
	}
	mode := "/panelregionalservice"
	if request.Standard {
		mode = "/panelfallbackservice"
	}
	return installTunnel(path, mode, expected)
}

func IPCStartPanelFallback(name string, standard bool, fingerprint string) error {
	bytes, err := hex.DecodeString(fingerprint)
	if err != nil || len(bytes) != 32 {
		return errors.New("invalid policy fingerprint")
	}
	request := panelFallbackRequest{Name: name, Standard: standard}
	copy(request.Expected[:], bytes)
	rpcMutex.Lock()
	defer rpcMutex.Unlock()
	if err := rpcEncoder.Encode(StartPanelFallbackMethodType); err != nil {
		return err
	}
	if err := rpcEncoder.Encode(request); err != nil {
		return err
	}
	return rpcDecodeError()
}
