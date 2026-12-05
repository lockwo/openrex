package procinfo

import (
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Job notifications, as Rex reads them: every terminal job posts to one
// completion port, keyed by job, which a dedicated thread drains. A new or
// exited process updates which job holds each process id, and wakes the
// job's watcher.

// Job notification messages (JOB_OBJECT_MSG_*).
const (
	jobMsgActiveProcessZero   = 4
	jobMsgNewProcess          = 6
	jobMsgExitProcess         = 7
	jobMsgAbnormalExitProcess = 8
)

var jobPort struct {
	once sync.Once
	port windows.Handle
	err  error

	mu     sync.Mutex
	failed error // set once the port can no longer be read
	seq    uintptr
	jobs   map[uintptr]*ProcessJob
	pids   map[uint32]uintptr // process id -> key of the job holding it
}

var getQueuedCompletionStatus = kernel32.NewProc("GetQueuedCompletionStatus")

func jobCompletionPort() (windows.Handle, error) {
	jobPort.once.Do(func() {
		jobPort.port, jobPort.err = windows.CreateIoCompletionPort(windows.InvalidHandle, 0, 0, 1)
		if jobPort.err == nil {
			jobPort.jobs = make(map[uintptr]*ProcessJob)
			jobPort.pids = make(map[uint32]uintptr)
			go readJobPort(jobPort.port)
		}
	})
	if jobPort.err != nil {
		return 0, jobPort.err
	}
	jobPort.mu.Lock()
	defer jobPort.mu.Unlock()
	return jobPort.port, jobPort.failed
}

func registerJob(j *ProcessJob) uintptr {
	jobPort.mu.Lock()
	defer jobPort.mu.Unlock()
	jobPort.seq++
	jobPort.jobs[jobPort.seq] = j
	return jobPort.seq
}

func unregisterJob(j *ProcessJob) {
	jobPort.mu.Lock()
	w := j.watch
	j.watch = nil
	if j.key != 0 {
		delete(jobPort.jobs, j.key)
		for pid, key := range jobPort.pids {
			if key == j.key {
				delete(jobPort.pids, pid)
			}
		}
	}
	jobPort.mu.Unlock()
	if w != nil {
		w.stop()
	}
}

// lookupJob is the terminal job the notifications last placed pid in.
func lookupJob(pid int) *ProcessJob {
	jobPort.mu.Lock()
	defer jobPort.mu.Unlock()
	key, ok := jobPort.pids[uint32(pid)]
	if !ok {
		return nil
	}
	return jobPort.jobs[key]
}

func readJobPort(port windows.Handle) {
	// The thread waits in the kernel for as long as the server runs.
	runtime.LockOSThread()
	for {
		// The message's process id arrives where an OVERLAPPED pointer
		// would: read it as a number, never as a pointer.
		var msg uint32
		var key, pid uintptr
		ok, _, err := getQueuedCompletionStatus.Call(uintptr(port), uintptr(unsafe.Pointer(&msg)), uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(&pid)), uintptr(windows.INFINITE))
		if ok == 0 {
			if pid != 0 {
				continue
			}
			failJobPort(err)
			return
		}
		applyJobMessage(msg, key, uint32(pid))
	}
}

// failJobPort stops tracking every job, as Rex does when its port fails:
// their notifications stop, and no terminal can start another job.
func failJobPort(err error) {
	jobPort.mu.Lock()
	jobPort.failed = errors.Join(errors.New("exit notification failed"), err)
	var watches []*jobWatch
	for _, j := range jobPort.jobs {
		if j.watch != nil {
			watches = append(watches, j.watch)
			j.watch = nil
		}
	}
	clear(jobPort.jobs)
	clear(jobPort.pids)
	jobPort.mu.Unlock()
	for _, w := range watches {
		w.stop()
	}
}

func applyJobMessage(msg uint32, key uintptr, pid uint32) {
	switch msg {
	case jobMsgActiveProcessZero, jobMsgNewProcess, jobMsgExitProcess, jobMsgAbnormalExitProcess:
	default:
		return
	}
	jobPort.mu.Lock()
	defer jobPort.mu.Unlock()
	j := jobPort.jobs[key]
	if j == nil {
		return
	}
	if j.watch != nil {
		j.watch.notify()
	}
	switch msg {
	case jobMsgNewProcess:
		jobPort.pids[pid] = key
	case jobMsgExitProcess, jobMsgAbnormalExitProcess:
		if jobPort.pids[pid] == key {
			delete(jobPort.pids, pid)
		}
	case jobMsgActiveProcessZero:
		for p, k := range jobPort.pids {
			if k == key {
				delete(jobPort.pids, p)
			}
		}
	}
}

// Watch has fn called after processes start or exit in the job, as Rex
// hints its port scan: the calls of every watched job are made together,
// one call for any number of messages, and the next ones no sooner than
// 25 ms later. stop ends the calls.
func (j *ProcessJob) Watch(fn func()) (stop func()) {
	w := &jobWatch{fn: fn, index: -1}
	jobNotifier.mu.Lock()
	w.index = len(jobNotifier.watches)
	jobNotifier.watches = append(jobNotifier.watches, w)
	if !jobNotifier.running {
		jobNotifier.running = true
		go jobNotifier.run()
	}
	jobNotifier.mu.Unlock()
	jobPort.mu.Lock()
	registered := j.key != 0 && jobPort.jobs[j.key] == j
	if registered {
		j.watch = w
	}
	jobPort.mu.Unlock()
	if !registered {
		w.stop()
	}
	return w.stop
}

// notifyPause is how long Rex waits after a round of job watch calls
// before the next.
const notifyPause = 25 * time.Millisecond

type jobWatch struct {
	fn      func()
	pending atomic.Bool
	index   int // in jobNotifier.watches, or -1 once stopped
}

var jobNotifier = &notifier{wake: make(chan struct{}, 1)}

type notifier struct {
	wake    chan struct{}
	mu      sync.Mutex
	watches []*jobWatch
	running bool
}

func (w *jobWatch) notify() {
	if !w.pending.Swap(true) {
		select {
		case jobNotifier.wake <- struct{}{}:
		default:
		}
	}
}

func (w *jobWatch) stop() {
	n := jobNotifier
	n.mu.Lock()
	defer n.mu.Unlock()
	i := w.index
	if i < 0 {
		return
	}
	last := len(n.watches) - 1
	n.watches[i] = n.watches[last]
	n.watches[i].index = i
	n.watches[last] = nil
	n.watches = n.watches[:last]
	w.index = -1
	if len(n.watches) == 0 && cap(n.watches) > 64 {
		n.watches = nil
	}
	// Let the notifier see it has nothing left to watch.
	select {
	case n.wake <- struct{}{}:
	default:
	}
}

func (n *notifier) run() {
	var due []func()
	for {
		<-n.wake
		n.mu.Lock()
		if len(n.watches) == 0 {
			n.running = false
			n.mu.Unlock()
			return
		}
		for _, w := range n.watches {
			if w.pending.Swap(false) {
				due = append(due, w.fn)
			}
		}
		n.mu.Unlock()
		for _, fn := range due {
			fn()
		}
		if len(due) > 0 {
			clear(due)
			due = due[:0]
			time.Sleep(notifyPause)
		}
	}
}
