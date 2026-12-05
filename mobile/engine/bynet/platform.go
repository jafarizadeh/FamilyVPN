// SPDX-License-Identifier: GPL-3.0-or-later
package bynet

import (
	"encoding/json"
	"errors"
	"runtime"
	"sync"

	box "github.com/sagernet/sing-box"
	lib "github.com/sagernet/sing-box/experimental/libbox"
)

// Host is implemented by Android VpnService or Apple's NEPacketTunnelProvider.
type Host interface {
	OpenTun(settings string) (int32, error)
	Protect(fd int32) bool
	StartMonitor(updates *Updates) error
	StopMonitor()
}

type Updates struct {
	mu       sync.RWMutex
	listener lib.InterfaceUpdateListener
	current  *lib.NetworkInterface
}

func (u *Updates) Network(name string, index int32, expensive bool, constrained bool) {
	u.mu.Lock()
	if index > 0 && name != "" {
		u.current = &lib.NetworkInterface{Name: name, Index: index, Flags: 65, Type: lib.InterfaceTypeOther, Metered: expensive}
	} else {
		u.current = nil
		index = -1
	}
	listener := u.listener
	u.mu.Unlock()
	if listener != nil {
		listener.UpdateDefaultInterface(name, index, expensive, constrained)
	}
}

type platform struct {
	host    Host
	updates Updates
}
type interfaces struct{ value *lib.NetworkInterface }

func (i *interfaces) HasNext() bool               { return i.value != nil }
func (i *interfaces) Next() *lib.NetworkInterface { v := i.value; i.value = nil; return v }

type address struct {
	IP     string
	Mask   string
	Prefix int32
}

func addresses(iter lib.RoutePrefixIterator) []address {
	result := []address{}
	for iter.HasNext() {
		p := iter.Next()
		result = append(result, address{p.Address(), p.Mask(), p.Prefix()})
	}
	return result
}
func (p *platform) OpenTun(o lib.TunOptions) (int32, error) {
	dns, err := o.GetDNSServerAddress()
	if err != nil {
		return -1, err
	}
	servers := []string{}
	for dns.HasNext() {
		servers = append(servers, dns.Next())
	}
	data, err := json.Marshal(struct {
		V4, V6 []address
		DNS    []string
		MTU    int32
	}{addresses(o.GetInet4Address()), addresses(o.GetInet6Address()), servers, o.GetMTU()})
	if err != nil {
		return -1, err
	}
	return p.host.OpenTun(string(data))
}
func (p *platform) StartDefaultInterfaceMonitor(l lib.InterfaceUpdateListener) error {
	p.updates.mu.Lock()
	p.updates.listener = l
	p.updates.mu.Unlock()
	return p.host.StartMonitor(&p.updates)
}
func (p *platform) CloseDefaultInterfaceMonitor(lib.InterfaceUpdateListener) error {
	p.host.StopMonitor()
	p.updates.mu.Lock()
	p.updates.listener = nil
	p.updates.mu.Unlock()
	return nil
}
func (p *platform) GetInterfaces() (lib.NetworkInterfaceIterator, error) {
	p.updates.mu.RLock()
	defer p.updates.mu.RUnlock()
	return &interfaces{p.updates.current}, nil
}
func (*platform) UsePlatformAutoDetectInterfaceControl() bool { return runtime.GOOS == "android" }
func (p *platform) AutoDetectInterfaceControl(fd int32) error {
	if !p.host.Protect(fd) {
		return errors.New("socket protection refused")
	}
	return nil
}
func (*platform) UnderNetworkExtension() bool              { return runtime.GOOS == "ios" }
func (*platform) IncludeAllNetworks() bool                 { return false }
func (*platform) LocalDNSTransport() lib.LocalDNSTransport { return nil }
func (*platform) ReadWIFIState() *lib.WIFIState            { return nil }
func (*platform) ClearDNSCache()                           {}
func (*platform) RegisterMyInterface(string)               {}
func (*platform) TailscaleHostname() string                { return "" }
func (*platform) UsePlatformShell() bool                   { return false }
func (*platform) UsePlatformBridge() bool                  { return false }

var unsupported = errors.New("feature unavailable in ByNet")

func (*platform) FindConnectionOwner(int32, string, int32, string, int32) (*lib.ConnectionOwner, error) {
	return nil, unsupported
}
func (*platform) SendNotification(*lib.Notification) error              { return unsupported }
func (*platform) CancelNotification(string, int32) error                { return unsupported }
func (*platform) StartNeighborMonitor(lib.NeighborUpdateListener) error { return unsupported }
func (*platform) CloseNeighborMonitor(lib.NeighborUpdateListener) error { return nil }
func (*platform) CheckPlatformShell() error                             { return unsupported }
func (*platform) OpenShellSession(*lib.PlatformUser, string, lib.StringIterator, string, int32, int32) (lib.ShellSession, error) {
	return nil, unsupported
}
func (*platform) LookupUser(string) (*lib.PlatformUser, error)               { return nil, unsupported }
func (*platform) LookupSFTPServer() (string, error)                          { return "", unsupported }
func (*platform) ReadSystemSSHHostKey() (string, error)                      { return "", unsupported }
func (*platform) CreateBridge(*lib.BridgeOptions) (lib.BridgeSession, error) { return nil, unsupported }

type Session struct {
	box  *box.Box
	once sync.Once
}

func Start(profile string, host Host) (*Session, error) {
	normalized, err := Validate(profile)
	if err != nil {
		return nil, err
	}
	instance, err := lib.StartByNet(normalized, &platform{host: host})
	if err != nil {
		return nil, errors.New("VPN engine could not start")
	}
	return &Session{box: instance}, nil
}
func (s *Session) Stop() { s.once.Do(func() { s.box.Close() }) }
