//go:build windows && amd64 && cgo

package record_test

import (
	"bytes"
	"errors"
	record "rspa.local/record"
	"testing"
)

func TestPublicRecordABI(t *testing.T) {
	key := make([]byte, 32)
	s, err := record.Generate(key)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	o, err := record.Import(key)
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	clear(key)
	aad := []byte{1, 0, 2}
	for _, n := range []int{0, 3, 65536} {
		plain := bytes.Repeat([]byte{7}, n)
		wire, err := s.Seal(aad, plain)
		if err != nil || len(wire) != 73+n || wire[0] != 3 {
			t.Fatalf("seal %d: %v", n, err)
		}
		out, err := o.Open(aad, wire)
		if err != nil || !bytes.Equal(out, plain) {
			t.Fatalf("open %d: %v", n, err)
		}
		wire[len(wire)-1] ^= 1
		if _, err = o.Open(aad, wire); !errors.Is(err, record.Status(2)) {
			t.Fatalf("tampering: %v", err)
		}
	}
	copyOfSender := s
	copyOfSender.Close()
	if _, err = s.Seal(nil, nil); !errors.Is(err, record.Status(1)) {
		t.Fatalf("closed handle: %v", err)
	}
}
