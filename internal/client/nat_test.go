package client_test

import (
	"reflect"
	"strconv"
	"testing"
	"vpskit/internal/model"
)

func TestNATExportsPublicPortAndPreservesTLSAndCredentials(t *testing.T) {
	for _, server := range []string{"203.0.113.20", "2001:db8::20"} {
		t.Run(server, func(t *testing.T) {
			s := fixture(t)
			s.Server = server
			for i, k := range model.Kinds {
				s.Nodes[k].ExternalPort = 20221 + i
			}
			before := model.Clone(s)
			files := render(t, s)
			out := indexed(t, document(t, files, "sing-box.json"), "outbounds", "tag")
			fragment := indexed(t, document(t, files, "sing-box-outbounds.json"), "outbounds", "tag")
			proxies := indexed(t, document(t, files, "mihomo.yaml"), "proxies", "name")
			uri := links(t, files)
			for _, k := range model.Kinds {
				n := s.Nodes[k]
				equal(t, out[n.Name]["server_port"], float64(n.ExternalPort))
				equal(t, out[n.Name]["server"], server)
				equal(t, fragment[n.Name], out[n.Name])
				if k == "anytls" {
					if proxies[n.Name] != nil || uri[n.Name] != nil {
						t.Fatal("unsupported AnyTLS artifact exported")
					}
					continue
				}
				equal(t, proxies[n.Name]["port"], float64(n.ExternalPort))
				equal(t, uri[n.Name].Hostname(), server)
				equal(t, uri[n.Name].Port(), strconv.Itoa(n.ExternalPort))
				if k == "ws" {
					equal(t, uri[n.Name].Query().Get("sni"), n.Host)
				}
				if k == "reality" {
					equal(t, uri[n.Name].Query().Get("pbk"), n.PublicKey)
				}
				if k == "hy2" {
					equal(t, uri[n.Name].User.Username(), n.Password)
				}
			}
			if !reflect.DeepEqual(s, before) {
				t.Fatal("renderer mutated source")
			}
		})
	}
}
