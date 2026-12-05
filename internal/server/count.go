package server

// SessionCount is the number of live session layouts, not the number of
// running children. Completed blocks remain in a layout until closed.
func (s *Server) SessionCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.tree.Sessions)
}

// ClientCount counts the connected clients of every transport, and the
// control clients waiting to resume, which keep a --exit-empty server
// running as on Rex.
func (s *Server) ClientCount() int { return s.otherClients("", true) }
