package events

import "testing"

func TestReplay(t *testing.T) {
	var l Log
	for i := range capacity + 2 {
		l.Emit("split", "a", "b", i)
	}
	b, _ := l.batch(0, "a")
	if !b.Lost || len(b.Events) != capacity || b.Events[0].Seq != 3 {
		t.Fatal(b.Next)
	}
	filtered, _ := l.batch(4, "c")
	if filtered.Lost || len(filtered.Events) != 0 || filtered.Next != capacity+2 {
		t.Fatal(filtered)
	}
	resume, _ := l.batch(b.Next, "a")
	if len(resume.Events) != 0 || resume.Lost {
		t.Fatal(resume)
	}
	restart, _ := l.batch(b.Next+1, "a")
	if !restart.Lost {
		t.Fatal("unnoticed server restart")
	}
}
