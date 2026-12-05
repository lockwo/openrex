package server

const (
	historyLimit = 1 << 20
	outputChunk  = 64 << 10
)

// history grows on demand up to historyLimit. All public offsets count bytes
// from the start of this PTY, including bytes that have already been evicted.
type history struct {
	buf []byte
	end int64
}

func (h *history) append(p []byte) {
	if n := min(len(p), historyLimit-len(h.buf)); n > 0 {
		h.buf = append(h.buf, p[:n]...)
		p = p[n:]
		h.end += int64(n)
	}
	for len(p) != 0 {
		n := copy(h.buf[h.end%historyLimit:], p)
		h.end += int64(n)
		p = p[n:]
	}
}

type output struct {
	StreamID string `json:"stream_id"`
	Start    int64  `json:"start"`
	Next     int64  `json:"next"`
	Data     []byte `json:"data"`
	ExitCode *int   `json:"exit_code"`
	// Process is the program's own result, as Rex reports it to a waiting
	// client: its exit code, or -1 and an error after a signal.
	Process *processExit `json:"process_exit,omitempty"`
}

func (h *history) read(offset int64, exit *int) output {
	start := min(h.end, max(offset, h.end-int64(len(h.buf))))
	n := min(int64(outputChunk), h.end-start)
	out := output{Start: start, Next: start + n, Data: make([]byte, n)}
	if n > 0 {
		k := copy(out.Data, h.buf[start%historyLimit:])
		copy(out.Data[k:], h.buf)
	}
	if out.Next == h.end {
		out.ExitCode = exit
	}
	return out
}
