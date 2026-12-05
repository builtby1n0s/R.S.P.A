package noisechannel

import (
	"bytes"
	"net"
	"testing"
	"time"
)

type result struct {
	c *Channel
	e error
}

func identities(t *testing.T) (Identity, Identity) {
	t.Helper()
	a, e := GenerateIdentity()
	if e != nil {
		t.Fatal(e)
	}
	b, e := GenerateIdentity()
	if e != nil {
		t.Fatal(e)
	}
	return a, b
}
func connect(t *testing.T, wrong bool) (result, result) {
	t.Helper()
	a, b := identities(t)
	u, v := net.Pipe()
	u.SetDeadline(time.Now().Add(5 * time.Second))
	v.SetDeadline(time.Now().Add(5 * time.Second))
	pin := a.Public()
	if wrong {
		other, _ := identities(t)
		pin = other.Public()
	}
	done := make(chan result, 1)
	go func() { c, e := Handshake(v, false, b, pin); done <- result{c, e} }()
	c, e := Handshake(u, true, a, b.Public())
	return result{c, e}, <-done
}
func TestMutualPinAndDirections(t *testing.T) {
	a, b := connect(t, false)
	if a.e != nil || b.e != nil {
		t.Fatal(a.e, b.e)
	}
	defer a.c.Close()
	defer b.c.Close()
	for _, m := range [][]byte{nil, []byte("reply"), make([]byte, MaxPayload)} {
		done := make(chan error, 1)
		go func() { done <- a.c.Send(m) }()
		got, e := b.c.Receive()
		if e != nil || !bytes.Equal(got, m) {
			t.Fatal("receive", e)
		}
		if e = <-done; e != nil {
			t.Fatal(e)
		}
		a, b = b, a
	}
}
func TestWrongPin(t *testing.T) {
	a, b := connect(t, true)
	if a.e == nil || b.e == nil {
		t.Fatal("accepted incorrect pin")
	}
}
func TestRepeatedFrame(t *testing.T) {
	a, b := connect(t, false)
	if a.e != nil || b.e != nil {
		t.Fatal(a.e, b.e)
	}
	defer a.c.Close()
	defer b.c.Close()
	wire, e := a.c.send.Encrypt(nil, nil, []byte("once"))
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() {
		e := writeFrame(a.c.conn, wire)
		if e == nil {
			e = writeFrame(a.c.conn, wire)
		}
		done <- e
	}()
	if _, e = b.c.Receive(); e != nil {
		t.Fatal(e)
	}
	if msg, e := b.c.Receive(); e == nil || msg != nil {
		t.Fatal("accepted replay")
	}
	<-done
}
