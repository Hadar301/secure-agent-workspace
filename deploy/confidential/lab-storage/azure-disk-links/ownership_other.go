//go:build !linux

// SPDX-License-Identifier: Apache-2.0
package main

import "net"

type unsupportedOwnershipFS struct{}

func newOwnershipFS() ownershipFS { return unsupportedOwnershipFS{} }
func (unsupportedOwnershipFS) Open(ownershipConfig, ownershipRequest) (ownershipRoot, error) {
	return nil, ownershipRejected
}
func ownershipPeer(net.Conn) bool { return false }
