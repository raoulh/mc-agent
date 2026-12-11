//go:build linux

package main

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// terminate sends SIGTERM through a pidfd, so a pid reused after verify
// cannot receive it.
func terminate(pid int, verify func() error) error {
	fd, err := unix.PidfdOpen(pid, 0)
	if errors.Is(err, unix.ENOSYS) {
		return terminateByPid(pid, verify)
	}
	if err != nil {
		return fmt.Errorf("cannot open process %d: %w", pid, err)
	}
	defer func() { _ = unix.Close(fd) }()
	if err := verify(); err != nil {
		return err
	}
	// verify looked the pid up again: it saw the process of fd only if that
	// process has not exited since the pidfd was opened.
	if err := unix.PidfdSendSignal(fd, 0, nil, 0); err != nil {
		return fmt.Errorf("process %d exited during the check: %w", pid, err)
	}
	if err := unix.PidfdSendSignal(fd, unix.SIGTERM, nil, 0); err != nil {
		return fmt.Errorf("cannot kill process %d: %w", pid, err)
	}
	return nil
}
