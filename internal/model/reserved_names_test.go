package model

import "testing"

func TestRejectMihomoBuiltinNodeNames(t *testing.T) {
	for _, name := range []string{"REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "reject", "Pass"} {
		t.Run(name, func(t *testing.T) {
			s := validState(t)
			s.Nodes["reality"].Name = name
			if err := Validate(s); err == nil {
				t.Fatal("accepted a name that collides with a Mihomo builtin")
			}
		})
	}
}
