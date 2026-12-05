package procinfo

import (
	"errors"
	"sync"

	"golang.org/x/sys/unix"
)

// exits follows processes' exits with a pidfd each, in one epoll.
var exits struct {
	once sync.Once
	ep   int
	err  error
	mu   sync.Mutex
	fns  map[int32]func() // by pidfd
}

func watchExit(pid int, fn func()) error {
	exits.once.Do(func() {
		exits.ep, exits.err = unix.EpollCreate1(unix.EPOLL_CLOEXEC)
		if exits.err == nil {
			exits.fns = map[int32]func(){}
			go readExits(exits.ep)
		}
	})
	if exits.err != nil {
		return exits.err
	}
	fd, err := unix.PidfdOpen(pid, 0)
	if errors.Is(err, unix.ESRCH) {
		return ErrNoProcess
	}
	if err != nil {
		return err
	}
	unix.CloseOnExec(fd)
	exits.mu.Lock()
	defer exits.mu.Unlock()
	exits.fns[int32(fd)] = fn
	if err := unix.EpollCtl(exits.ep, unix.EPOLL_CTL_ADD, fd, &unix.EpollEvent{Events: unix.EPOLLIN, Fd: int32(fd)}); err != nil {
		delete(exits.fns, int32(fd))
		unix.Close(fd)
		return err
	}
	return nil
}

func readExits(ep int) {
	events := make([]unix.EpollEvent, 32)
	for {
		n, err := unix.EpollWait(ep, events, -1)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return
		}
		for _, ev := range events[:n] {
			exits.mu.Lock()
			fn := exits.fns[ev.Fd]
			delete(exits.fns, ev.Fd)
			_ = unix.EpollCtl(ep, unix.EPOLL_CTL_DEL, int(ev.Fd), nil)
			unix.Close(int(ev.Fd))
			exits.mu.Unlock()
			if fn != nil {
				fn()
			}
		}
	}
}
