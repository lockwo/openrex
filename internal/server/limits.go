package server

import "fmt"

// Limits bound what clients can create, as server run's --max-* flags set
// them. Zero means no limit.
type Limits struct {
	Sessions, Blocks, Windows, Panes int
}

// DefaultLimits are server run's defaults.
var DefaultLimits = Limits{Sessions: 64, Blocks: 1024, Windows: 64, Panes: 64}

// SetLimits replaces the limits. Negative values mean no limit.
func (s *Server) SetLimits(l Limits) {
	s.mu.Lock()
	s.limits = l
	s.mu.Unlock()
}

const limitReached = "limit reached"

func (s *Server) sessionLimitLocked() error {
	if n := s.limits.Sessions; n > 0 && len(s.tree.Sessions) >= n {
		return &fault{409, fmt.Sprintf("server already has its maximum of %d sessions; destroy one before creating another", n)}
	}
	return nil
}

func (s *Server) blockLimitLocked() error {
	n := s.limits.Blocks
	if n <= 0 {
		return nil
	}
	count := 0
	for _, se := range s.tree.Sessions {
		count += len(se.Detached)
		for _, w := range se.Windows {
			count += len(w.Blocks)
		}
	}
	if count >= n {
		return &fault{409, fmt.Sprintf("%s: the server already has its maximum of %d blocks; close one before creating another", limitReached, n)}
	}
	return nil
}

// windowLimitLocked refuses another window in se, opened or moved in.
func (s *Server) windowLimitLocked(se *session, moving bool) error {
	n := s.limits.Windows
	if n <= 0 || len(se.Windows) < n {
		return nil
	}
	if moving {
		return &fault{409, fmt.Sprintf("%s: the session already has its maximum of %d windows; close one before moving another in", limitReached, n)}
	}
	return &fault{409, fmt.Sprintf("%s: the session already has its maximum of %d windows; close one before opening another", limitReached, n)}
}

// paneLimitLocked refuses another pane in w.
func (s *Server) paneLimitLocked(w *window) error {
	if n := s.limits.Panes; n > 0 && len(w.Blocks)+1 > n {
		return &fault{409, fmt.Sprintf("%s: window %s would have %d panes, more than its maximum of %d; close a pane or use another window", limitReached, w.ID, len(w.Blocks)+1, n)}
	}
	return nil
}
