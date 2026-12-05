//go:build !linux && !windows && (!darwin || !cgo)

package procinfo

func describe(int) Process { return Process{} }

func scan(int) Listeners { return Listeners{} }

func scanAll(leaders []int) []Listeners { return make([]Listeners, len(leaders)) }

func startArgs(int) (string, []string) { return "", nil }

func parent(int) int { return 0 }

func launch(int) ([]string, []string, bool) { return nil, nil, false }

func group(int) int { return 0 }

func children(int) []int { return nil }

func startID(int) string { return "" }
