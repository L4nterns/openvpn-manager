package infra

import "ovpn-manager/internal/domain"

type NetworkInspector interface {
	IsPortListening(proto domain.Proto, port int, bindIP string) (bool, error)
	VerifyLocalTCPPortOwner(port int, expectedExePath string) error
	IsIPv4ForwardingEnabled() (bool, error)
}
