//go:build darwin || freebsd

package procinfo

import (
	"errors"
	"sync"

	"golang.org/x/sys/unix"
)

// exits follows processes' exits with one kqueue.
var exits struct {
	once sync.Once
	kq   int
	err  error
	mu   sync.Mutex
	fns  map[int][]func()
}

func watchExit(pid int, fn func()) error {
	exits.once.Do(func() {
		exits.kq, exits.err = unix.Kqueue()
		if exits.err == nil {
			unix.CloseOnExec(exits.kq)
			exits.fns = map[int][]func(){}
			go readExits(exits.kq)
		}
	})
	if exits.err != nil {
		return exits.err
	}
	exits.mu.Lock()
	defer exits.mu.Unlock()
	if len(exits.fns[pid]) > 0 {
		exits.fns[pid] = append(exits.fns[pid], fn)
		return nil
	}
	var ev unix.Kevent_t
	unix.SetKevent(&ev, pid, unix.EVFILT_PROC, unix.EV_ADD|unix.EV_ONESHOT)
	ev.Fflags = unix.NOTE_EXIT
	if _, err := unix.Kevent(exits.kq, []unix.Kevent_t{ev}, nil, nil); err != nil {
		if errors.Is(err, unix.ESRCH) {
			return ErrNoProcess
		}
		return err
	}
	exits.fns[pid] = []func(){fn}
	return nil
}

func readExits(kq int) {
	events := make([]unix.Kevent_t, 32)
	for {
		n, err := unix.Kevent(kq, nil, events, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return
		}
		for _, ev := range events[:n] {
			pid := int(ev.Ident)
			exits.mu.Lock()
			fns := exits.fns[pid]
			delete(exits.fns, pid)
			exits.mu.Unlock()
			for _, fn := range fns {
				fn()
			}
		}
	}
}
