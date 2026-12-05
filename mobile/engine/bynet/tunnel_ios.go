//go:build ios

package bynet

import lib "github.com/sagernet/sing-box/experimental/libbox"

// TunnelFD locates the utun already established by Network Extension.
func TunnelFD() int32 { return lib.GetTunnelFileDescriptor() }
