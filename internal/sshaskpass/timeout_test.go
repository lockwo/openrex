package sshaskpass

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestTimeoutExcludesQuestion(t *testing.T) {
	resume := pauseTimeouts()
	ctx, cancel := WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	select {
	case <-ctx.Done():
		resume()
		t.Fatal("connection timed out while a question was pending")
	case <-time.After(40 * time.Millisecond):
	}
	resume()
	select {
	case <-ctx.Done():
		if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
			t.Fatalf("Err = %v", ctx.Err())
		}
	case <-time.After(time.Second):
		t.Fatal("connection timeout did not resume after the answer")
	}
}

func TestCancelWhileQuestionPending(t *testing.T) {
	resume := pauseTimeouts()
	defer resume()
	parent, stop := context.WithCancel(context.Background())
	ctx, cancel := WithTimeout(parent, time.Hour)
	defer cancel()
	stop()
	select {
	case <-ctx.Done():
		if !errors.Is(ctx.Err(), context.Canceled) {
			t.Fatalf("Err = %v", ctx.Err())
		}
	case <-time.After(time.Second):
		t.Fatal("cancellation waited for a user answer")
	}
}
