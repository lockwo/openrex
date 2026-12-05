//go:build darwin || freebsd

package rexcontrol

import "golang.org/x/sys/unix"

type peerCred struct {
	uid, gid uint32
	pid      int
}

func peerCredentials(fd int) (peerCred, error) {
	c, err := unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	if err != nil {
		return peerCred{}, err
	}
	p := peerCred{uid: c.Uid}
	if c.Ngroups > 0 {
		p.gid = c.Groups[0]
	}
	p.pid = peerPID(fd)
	return p, nil
}
