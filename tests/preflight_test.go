package tests

import (
	"context"
	"fmt"
	"testing"

	"vpskit/internal/model"
	"vpskit/internal/platform"
)

func TestPreflightRecognizesOwnedListenerAndRejectsForeignTCP443(t *testing.T) {
	for _, owned := range []bool{true, false} {
		t.Run(fmt.Sprintf("owned=%t", owned), func(t *testing.T) {
			p := model.PathsAt(t.TempDir())
			runner := func(_ context.Context, name string, args ...string) ([]byte, error) {
				switch name {
				case "sh":
					return nil, nil
				case "ss":
					return []byte("tcp LISTEN 0 128 0.0.0.0:443 0.0.0.0:* users:((\"sing-box\",pid=1234,fd=3))\n"), nil
				case "readlink":
					if owned {
						return []byte(p.Core()), nil
					}
					return []byte("/usr/bin/foreign-service"), nil
				case "cat":
					return []byte("0::/system.slice/vpskit-core.service\n"), nil
				default:
					return nil, fmt.Errorf("unexpected command %s %v", name, args)
				}
			}
			manager := &platform.Manager{Paths: p, Init: "systemd", Run: runner}
			err := manager.Preflight(context.Background(), fixture(t))
			if owned && err != nil {
				t.Fatalf("preflight rejected its own established TCP443 listener: %v", err)
			}
			if !owned && err == nil {
				t.Fatal("preflight accepted a foreign TCP443 listener")
			}
		})
	}
}

func TestRejectNonSemanticCoreVersions(t *testing.T) {
	for _, version := range []string{"1x14y7", "1/14/7", "1_14_7", "1.14.7;echo"} {
		t.Run(version, func(t *testing.T) {
			s := fixture(t)
			s.CoreVersion = version
			if err := model.Validate(s); err == nil {
				t.Errorf("accepted invalid core version %q", version)
			}
		})
	}
}
