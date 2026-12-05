package script

import (
	"encoding/json"
	"testing"
)

// Messages are those rex do prints for the same arguments.
func TestActionArgumentsFollowTheSchema(t *testing.T) {
	var schema object
	_ = json.Unmarshal([]byte(`{"type":"object","properties":{"s":{"type":"string"},"n":{"type":"number"},"b":{"type":"boolean"},"o":{"type":"object"},"x":{}},"required":["s"],"additionalProperties":false}`), &schema)
	got, err := typeArgs(schema, [][2]string{{"s", "1"}, {"n", "2"}, {"b", "yes"}, {"o", `{"k":1}`}, {"x", "5"}})
	if b, _ := json.Marshal(got); err != nil || string(b) != `{"b":true,"n":2,"o":{"k":1},"s":"1","x":5}` {
		t.Errorf("%s %v", b, err)
	}
	for pair, want := range map[[2]string]string{
		{"n", "x"}:   `n: expected a number, got "x"`,
		{"o", "[1]"}: `o: expected a JSON object, got "[1]"`,
		{"zz", "1"}:  `no argument named "zz"; the action takes s, b?, n?, o?, x?`,
	} {
		if _, err := typeArgs(schema, [][2]string{pair}); err == nil || err.Error() != want {
			t.Errorf("%v: %v", pair, err)
		}
	}
	// Without a schema a value's type comes from how it is written.
	if got, _ := typeArgs(nil, [][2]string{{"n", "2"}, {"s", "x"}}); got["n"] != 2.0 || got["s"] != "x" {
		t.Errorf("%v", got)
	}
}
