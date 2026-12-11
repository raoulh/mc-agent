//go:build linux

package main

import (
	"net"

	"golang.org/x/sys/unix"
)

// peerPID is the pid of the process listening behind c, 0 when unknown.
func peerPID(c *net.UnixConn) int {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0
	}
	pid := 0
	_ = raw.Control(func(fd uintptr) {
		if uc, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED); err == nil {
			pid = int(uc.Pid)
		}
	})
	return pid
}
