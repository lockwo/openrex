//go:build linux

package loginserver

import (
	"encoding/binary"
	"net"
	"os"
	"strconv"
	"time"
)

// wtmpPath is the login history that last and wtmpdb's importer read.
var wtmpPath = "/var/log/wtmp"

// glibc's struct utmp on 64-bit Linux.
const (
	utmpSize    = 384
	userProcess = 7
	deadProcess = 8
)

type loginRecord struct {
	line, id string
	pid      int
}

// recordLogin adds the account's login to wtmp, when the system keeps one,
// with the caller as its remote host. Its line is rex/PID.
func recordLogin(o SessionOptions, pid int) loginRecord {
	ps := strconv.Itoa(pid)
	id := ps
	if len(id) > 4 {
		id = id[len(id)-4:]
	}
	r := loginRecord{line: "rex/" + ps, id: id, pid: pid}
	r.write(userProcess, o.Account, o.Principal, o.RemoteAddr)
	return r
}

func (r loginRecord) logout() { r.write(deadProcess, "", "", "") }

func (r loginRecord) write(typ int16, user, host, addr string) {
	f, err := os.OpenFile(wtmpPath, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return
	}
	defer f.Close()
	b := make([]byte, utmpSize)
	binary.LittleEndian.PutUint16(b[0:], uint16(typ))
	binary.LittleEndian.PutUint32(b[4:], uint32(r.pid))
	copy(b[8:40], r.line)
	copy(b[40:44], r.id)
	copy(b[44:76], user)
	copy(b[76:332], host)
	now := time.Now()
	binary.LittleEndian.PutUint32(b[340:], uint32(now.Unix()))
	binary.LittleEndian.PutUint32(b[344:], uint32(now.Nanosecond()/1000))
	if ip := net.ParseIP(addr); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			copy(b[348:352], v4)
		} else {
			copy(b[348:364], ip.To16())
		}
	}
	_, _ = f.Write(b)
}
