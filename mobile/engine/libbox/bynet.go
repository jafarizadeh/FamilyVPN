// SPDX-License-Identifier: GPL-3.0-or-later
// Additive adapter for SagerNet sing-box v1.14.7. Use the platform wrapper
// without starting a command server or persisting config/crash snapshots.
package libbox

import (
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/service"
)

func StartByNet(profile string, host PlatformInterface) (*box.Box, error) {
	ctx := service.ContextWith[adapter.PlatformInterface](baseContext(host), &platformInterfaceWrapper{iif: host})
	opts, err := parseConfig(ctx, profile)
	if err != nil {
		return nil, err
	}
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		return nil, err
	}
	if err = instance.Start(); err != nil {
		return nil, err
	}
	return instance, nil
}
