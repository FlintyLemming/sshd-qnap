package server

import (
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// handleDirectTCPIP serves local port forwarding ("ssh -L", VS Code
// Remote-SSH). Only TCP is offered; Unix socket forwarding would expose
// root-only sockets such as docker.sock, because the daemon runs as root.
func (s *Server) handleDirectTCPIP(c *conn, nch ssh.NewChannel) {
	var d struct {
		DestAddr string
		DestPort uint32
		OrigAddr string
		OrigPort uint32
	}
	if err := ssh.Unmarshal(nch.ExtraData(), &d); err != nil || d.DestPort == 0 || d.DestPort > 65535 {
		_ = nch.Reject(ssh.ConnectionFailed, "invalid request")
		return
	}
	target := net.JoinHostPort(d.DestAddr, strconv.Itoa(int(d.DestPort)))
	tc, err := net.DialTimeout("tcp", target, 10*time.Second)
	if err != nil {
		_ = nch.Reject(ssh.ConnectionFailed, err.Error())
		return
	}
	ch, reqs, err := nch.Accept()
	if err != nil {
		tc.Close()
		return
	}
	go ssh.DiscardRequests(reqs)
	_, remove := c.addChannel("forward → " + target)
	defer remove()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(tc, ch)
		if cw, ok := tc.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(ch, tc)
		_ = ch.CloseWrite()
	}()
	wg.Wait()
	ch.Close()
	tc.Close()
}
