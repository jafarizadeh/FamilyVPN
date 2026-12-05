//go:build !ios

package bynet

func TunnelFD() int32 { return -1 }
