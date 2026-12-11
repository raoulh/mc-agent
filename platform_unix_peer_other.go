//go:build !windows && !linux && !darwin

package main

import "net"

// peerPID is unknown here: SSH_AGENT_PID is then left out of the output.
func peerPID(*net.UnixConn) int { return 0 }
