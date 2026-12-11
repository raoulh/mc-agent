//go:build !windows && !linux

package main

// Without pidfd, the pid may be reused between verify and the signal.
func terminate(pid int, verify func() error) error { return terminateByPid(pid, verify) }
