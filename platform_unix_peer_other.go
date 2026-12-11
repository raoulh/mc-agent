//go:build !windows && !linux && !darwin

package main

import "net"

// No peer credential API is wired here: only the owner and mode of the socket file protect it.
func peerCred(*net.UnixConn) (peer, error) { return peer{}, errNoPeerCred }
