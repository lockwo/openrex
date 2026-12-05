//go:build unix

package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
)

func proxy(addr, to string) {
	if network(addr) == "unix" {
		os.Remove(addr)
	}
	l, err := net.Listen(network(addr), addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(l.Addr().String())
	var mu sync.Mutex
	live := map[net.Conn]bool{}
	cut := make(chan os.Signal, 1)
	signal.Notify(cut, syscall.SIGUSR1)
	go func() {
		for range cut {
			mu.Lock()
			for c := range live {
				c.Close()
				delete(live, c)
			}
			mu.Unlock()
		}
	}()
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		t, err := net.Dial(network(to), to)
		if err != nil {
			c.Close()
			continue
		}
		mu.Lock()
		live[c], live[t] = true, true
		mu.Unlock()
		pipe := func(dst, src net.Conn) {
			_, _ = io.Copy(dst, src)
			dst.Close()
			src.Close()
		}
		go pipe(c, t)
		go pipe(t, c)
	}
}
