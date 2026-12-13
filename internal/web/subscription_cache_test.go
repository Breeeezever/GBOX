package web

import (
	"bytes"
	"os"
	"sync"
	"testing"
	"time"
	"vpskit/internal/model"
	"vpskit/internal/store"
)

func TestSubscriptionCacheConcurrentRotationAndExpiry(t *testing.T) {
	s, p := testState(t)
	s.Subscription, _ = model.NewSubscription()
	s.Subscription.Port = 18443
	save := func() {
		b, err := model.Encode(s)
		if err != nil {
			t.Fatal(err)
		}
		if err = store.Atomic(p.Applied(), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	save()
	var c subscriptionCache
	first, err := c.load(p.Applied())
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cached, err := c.load(p.Applied())
			if err != nil || cached != first {
				t.Error("same snapshot not shared")
				return
			}
			files, err := cached.render()
			if err != nil || len(files["sing-box.json"]) == 0 {
				t.Error("missing export", err)
			}
		}()
	}
	wg.Wait()
	first.expires = time.Now().Add(-time.Second)
	if _, err := first.render(); err == nil {
		t.Fatal("expired CA cached")
	}
	s.Subscription.IntervalHours = 14
	save()
	next, err := c.load(p.Applied())
	if err != nil || next == first || next.state.Subscription.RefreshHours() != 14 {
		t.Fatal("stale snapshot", err)
	}
	b, err := os.ReadFile(p.Applied())
	if err != nil {
		t.Fatal(err)
	}
	oldStat, _ := os.Stat(p.Applied())
	b = bytes.Replace(b, []byte(`"interval_hours": 14`), []byte(`"interval_hours": 15`), 1)
	if err = os.WriteFile(p.Applied(), b, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Chtimes(p.Applied(), oldStat.ModTime(), oldStat.ModTime()); err != nil {
		t.Fatal(err)
	}
	edited, err := c.load(p.Applied())
	if err != nil || edited.state.Subscription.RefreshHours() != 15 {
		t.Fatal("same-size edit was missed", err)
	}
	if err = os.WriteFile(p.Applied(), []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = c.load(p.Applied()); err == nil {
		t.Fatal("stale cache after invalid state")
	}
	if err = os.Remove(p.Applied()); err != nil {
		t.Fatal(err)
	}
	if _, err = c.load(p.Applied()); err == nil {
		t.Fatal("stale cache after removal")
	}
}
