package model

import "testing"

func TestListenersAvoidExpandingVirtualPorts(t *testing.T) {
	s := validState(t)
	s.Nodes["hy2"].Hop = "20000-24095"
	s.Nodes["reality"].Port = 20001
	if err := Validate(s); err != nil {
		t.Fatal(err)
	}
	if len(Ports(s, true)) != len(Listeners(s, true))+4096 || len(PublicPorts(s)) != len(PublicListeners(s))+4096 {
		t.Fatal("wrong virtual port count")
	}
	s.Nodes["anytls"].Port = 20001
	if Validate(s) == nil {
		t.Fatal("TCP collision accepted")
	}
}
