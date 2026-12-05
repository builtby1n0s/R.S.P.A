// Package noisechannel authenticates an ordered stream using pinned peer keys.
package noisechannel

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"sync"

	"github.com/flynn/noise"
)

const MaxPayload = 65535 - 16

var suite = noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256)

// Identity is a static X25519 private key; distribute only Public().
type Identity struct{ key *ecdh.PrivateKey }

func GenerateIdentity() (Identity, error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	return Identity{key}, err
}
func LoadIdentity(raw []byte) (Identity, error) {
	key, err := ecdh.X25519().NewPrivateKey(raw)
	return Identity{key}, err
}
func (id Identity) Public() []byte { return id.key.PublicKey().Bytes() }

func writeFrame(w io.Writer, data []byte) error {
	frame := make([]byte, 2+len(data))
	binary.BigEndian.PutUint16(frame, uint16(len(data)))
	copy(frame[2:], data)
	n, err := w.Write(frame)
	if err == nil && n != len(frame) {
		return io.ErrShortWrite
	}
	return err
}
func readFrame(r io.Reader, min, max int) ([]byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	size := int(binary.BigEndian.Uint16(header[:]))
	if size < min || size > max {
		return nil, errors.New("invalid frame length")
	}
	frame := make([]byte, size)
	_, err := io.ReadFull(r, frame)
	return frame, err
}

// Channel owns its stream. Each direction has a separate implicit sequence number.
type Channel struct {
	conn       io.ReadWriteCloser
	send, recv *noise.CipherState
	tx, rx     sync.Mutex
}

// Handshake takes ownership of conn even on error. Both peer public keys must
// be provisioned out of band. Set deadlines on the connection before calling.
func Handshake(conn io.ReadWriteCloser, initiator bool, local Identity, peer []byte) (channel *Channel, err error) {
	defer func() {
		if err != nil {
			conn.Close()
		}
	}()
	if local.key == nil || len(peer) != 32 {
		return nil, errors.New("missing identity or peer pin")
	}
	hs, err := noise.NewHandshakeState(noise.Config{CipherSuite: suite, Pattern: noise.HandshakeKK,
		Initiator: initiator, StaticKeypair: noise.DHKey{Private: local.key.Bytes(), Public: local.Public()},
		PeerStatic: append([]byte(nil), peer...), Prologue: []byte("rspa/transport/kk/v1")})
	if err != nil {
		return nil, err
	}
	var forward, reverse *noise.CipherState
	for round := 0; round < 2; round++ {
		var data []byte
		if (round == 0) == initiator {
			data, forward, reverse, err = hs.WriteMessage(nil, nil)
			if err == nil {
				err = writeFrame(conn, data)
			}
		} else {
			data, err = readFrame(conn, 48, 48)
			if err == nil {
				_, forward, reverse, err = hs.ReadMessage(nil, data)
			}
		}
		if err != nil {
			return nil, err
		}
	}
	if !initiator {
		forward, reverse = reverse, forward
	}
	return &Channel{conn: conn, send: forward, recv: reverse}, nil
}
func (c *Channel) Close() error { return c.conn.Close() }
func (c *Channel) Send(msg []byte) error {
	if len(msg) > MaxPayload {
		return errors.New("message too large")
	}
	c.tx.Lock()
	defer c.tx.Unlock()
	wire, err := c.send.Encrypt(nil, nil, msg)
	if err == nil {
		err = writeFrame(c.conn, wire)
	}
	if err != nil {
		c.Close()
	}
	return err
}
func (c *Channel) Receive() ([]byte, error) {
	c.rx.Lock()
	defer c.rx.Unlock()
	wire, err := readFrame(c.conn, 16, 65535)
	if err == nil {
		wire, err = c.recv.Decrypt(nil, nil, wire)
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	return wire, nil
}
