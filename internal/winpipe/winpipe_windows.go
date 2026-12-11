//go:build windows

package winpipe

import (
	"errors"
	"fmt"
	"net"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// Listen creates the pipe name, reachable by the current user only.
func Listen(name string) (net.Listener, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser() // pseudo-handle: not closed
	if err != nil {
		return nil, fmt.Errorf("GetTokenUser: %w", err)
	}
	l, err := winio.ListenPipe(name, &winio.PipeConfig{SecurityDescriptor: SDDL(tu.User.Sid.String())})
	if err != nil {
		// go-winio creates the first instance with FILE_CREATE: an existing
		// pipe fails, and the code observed depends on the owner's DACL and
		// instance limit.
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) ||
			errors.Is(err, windows.ERROR_PIPE_BUSY) ||
			errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return nil, fmt.Errorf("%w: %w", ErrNameTaken, err)
		}
		return nil, err
	}
	return l, nil
}
