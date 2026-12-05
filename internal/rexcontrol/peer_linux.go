package rexcontrol

import "golang.org/x/sys/unix"

type peerCred struct {
	uid, gid uint32
	pid      int
}

func peerCredentials(fd int) (peerCred, error) {
	c, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return peerCred{}, err
	}
	return peerCred{uid: c.Uid, gid: c.Gid, pid: int(c.Pid)}, nil
}
