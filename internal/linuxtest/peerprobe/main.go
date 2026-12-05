// Command peerprobe connects to a unix socket, sends one line and prints
// what happens, for the end-to-end test of the agent's sockets
// (test/linux/e2e): the test runs it as the served user and as another
// user, and the agent must close the other user's connection without
// reading or answering. Test-only code; nothing in it ships.
//
//	peerprobe <socket> <hex of the bytes to send>
//
// It prints one line: "closed <n>" when the peer closed the connection
// after n bytes of reply, "open <n>" when the connection was still open
// two seconds after the last byte, or "error <text>".
package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Println("error usage: peerprobe <socket> <hex>")
		os.Exit(2)
	}
	send, err := hex.DecodeString(os.Args[2])
	if err != nil {
		fmt.Println("error", err)
		os.Exit(2)
	}
	c, err := net.DialTimeout("unix", os.Args[1], 5*time.Second)
	if err != nil {
		fmt.Println("error", err)
		os.Exit(1)
	}
	defer c.Close()
	// A write to a connection the peer has closed already may fail: that
	// is the answer, not an error of the probe.
	c.Write(send)
	n := 0
	buf := make([]byte, 4096)
	for {
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		m, err := c.Read(buf)
		n += m
		var ne net.Error
		switch {
		case err == nil:
			continue
		case errors.Is(err, io.EOF), errors.Is(err, net.ErrClosed):
			fmt.Println("closed", n)
		case errors.As(err, &ne) && ne.Timeout():
			fmt.Println("open", n)
		default:
			// A reset is how a close with unread data shows.
			fmt.Println("closed", n)
		}
		return
	}
}
