package server

// Windows terminals keep the server's own agent: Rex forwards SSH agents
// only between Unix machines.

func OpenAgentDir(string) error                            { return nil }
func CloseAgentDir()                                       {}
func agentDir() string                                     { return "" }
func terminalAgentPath(string) string                      { return "" }
func forwardAgentPath(string) string                       { return "" }
func serveTerminalAgent(string, string, string, *terminal) {}
func attachTerminalAgent(string, string)                   {}
func detachTerminalAgent(string)                           {}
func forwardAgentUp(string, any)                           {}
func forwardAgentDown(string, any) bool                    { return false }
func withAgent(env []string, _ string) []string            { return env }
