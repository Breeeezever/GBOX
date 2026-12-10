package tests

import (
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"
)

func startLoopbackPortForward(t *testing.T, network string, public, local int) {
	t.Helper()
	address := func(port int) string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(port)) }
	if network == "udp" {
		front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: public})
		if err != nil {
			t.Fatal(err)
		}
		target := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: local}
		sessions := map[string]*net.UDPConn{}
		done := make(chan struct{})
		var workers sync.WaitGroup
		go func() {
			defer close(done)
			buf := make([]byte, 65535)
			for {
				n, peer, err := front.ReadFromUDP(buf)
				if err != nil {
					return
				}
				upstream := sessions[peer.String()]
				if upstream == nil {
					upstream, err = net.DialUDP("udp4", nil, target)
					if err != nil {
						return
					}
					sessions[peer.String()] = upstream
					workers.Add(1)
					go func(c *net.UDPConn, p *net.UDPAddr) {
						defer workers.Done()
						response := make([]byte, 65535)
						for {
							n, err := c.Read(response)
							if err != nil {
								return
							}
							if _, err = front.WriteToUDP(response[:n], p); err != nil {
								return
							}
						}
					}(upstream, peer)
				}
				if _, err = upstream.Write(buf[:n]); err != nil {
					return
				}
			}
		}()
		t.Cleanup(func() {
			front.Close()
			<-done
			for _, c := range sessions {
				c.Close()
			}
			workers.Wait()
		})
		return
	}
	listener, err := net.Listen("tcp4", address(public))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var workers sync.WaitGroup
	var mu sync.Mutex
	active := map[net.Conn]bool{}
	stopping := false
	go func() {
		defer close(done)
		for {
			front, err := listener.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			active[front] = true
			mu.Unlock()
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer func() { front.Close(); mu.Lock(); delete(active, front); mu.Unlock() }()
				upstream, err := net.DialTimeout("tcp4", address(local), time.Second)
				if err != nil {
					return
				}
				mu.Lock()
				if stopping {
					mu.Unlock()
					upstream.Close()
					return
				}
				active[upstream] = true
				mu.Unlock()
				defer func() { upstream.Close(); mu.Lock(); delete(active, upstream); mu.Unlock() }()
				copied := make(chan struct{})
				go func() {
					io.Copy(front, upstream)
					front.(*net.TCPConn).CloseWrite()
					close(copied)
				}()
				io.Copy(upstream, front)
				upstream.(*net.TCPConn).CloseWrite()
				<-copied
			}()
		}
	}()
	t.Cleanup(func() {
		listener.Close()
		<-done
		mu.Lock()
		stopping = true
		for c := range active {
			c.Close()
		}
		mu.Unlock()
		workers.Wait()
	})
}
