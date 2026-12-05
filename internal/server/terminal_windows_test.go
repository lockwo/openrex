package server

import (
	"sync"
	"testing"
	"time"
)

func TestWindowsConcurrentTerminalRetirement(t *testing.T) {
	cwd := t.TempDir()
	commands := [...][]string{
		{"cmd.exe", "/d", "/q", "/c", "more"}, // same waiting command as the floating layer test
		{"cmd.exe", "/d", "/q"},
		{"cmd.exe", "/d", "/q", "/c", "exit", "0"}, // can exit before retirement starts
	}
	for i := range 20 {
		var terms [len(commands)]*terminal
		var errs [len(commands)]error
		var opened sync.WaitGroup
		for j, args := range commands {
			opened.Go(func() {
				term, err := spawn(ids{}, args, cwd, "", resumer{}, nil, termSize{})
				terms[j], errs[j] = term, err
				if err == nil {
					term.supervise(nil)
				}
			})
		}
		retired := make(chan struct{})
		go func() {
			opened.Wait()
			var removed []*terminal
			for _, term := range terms {
				if term != nil {
					removed = append(removed, term)
				}
			}
			var s Server
			s.retirements.Add(1)
			s.retireRemoved(removed)
			close(retired)
		}()
		select {
		case <-retired:
		case <-time.After(5 * time.Second):
			t.Fatalf("iteration %d: opening and retiring three terminals timed out", i)
		}
		for j, term := range terms {
			if errs[j] != nil {
				t.Fatalf("iteration %d, terminal %d: %v", i, j, errs[j])
			}
			select {
			case <-term.done:
				if term.processExit.Code == -1 {
					t.Fatalf("iteration %d, terminal %d: no exit status: %s", i, j, term.processExit.Error)
				}
			default:
				t.Fatalf("iteration %d, terminal %d: retirement returned before reap", i, j)
			}
		}
	}
}
