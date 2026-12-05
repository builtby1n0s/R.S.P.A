//go:build windows && amd64 && cgo

// Package record binds the R.S.P.A v1 Windows x64 record ABI.
package record

/*
#cgo CFLAGS: -I${SRCDIR}/../../include
#cgo LDFLAGS: -lrspa_record
#include "rspa.h"
*/
import "C"

import (
	"errors"
	"fmt"
	"sync"
	"unsafe"
)

type Status int32

func (s Status) Error() string { return fmt.Sprintf("R.S.P.A status %d", s) }
func check(s C.rspa_v1_status) error {
	if s != 0 {
		return Status(s)
	}
	return nil
}
func initialize() error {
	if C.rspa_v1_abi_version() != 1 {
		return errors.New("incompatible R.S.P.A ABI")
	}
	return check(C.rspa_v1_initialize())
}
func data(b []byte) *C.uint8_t { return (*C.uint8_t)(unsafe.Pointer(unsafe.SliceData(b))) }

// Copies share ownership. Close once all calls are complete; Close is idempotent.
type Sealer struct{ state *sender }
type sender struct {
	mu     sync.Mutex
	handle *C.rspa_v1_sealer
}
type Opener struct{ state *receiver }
type receiver struct {
	mu     sync.RWMutex
	handle *C.rspa_v1_opener
}

// Generate writes the fresh master into the caller's 32-byte buffer.
func Generate(master []byte) (Sealer, error) {
	if err := initialize(); err != nil {
		return Sealer{}, err
	}
	var handle *C.rspa_v1_sealer
	if err := check(C.rspa_v1_sealer_generate(&handle, data(master), C.size_t(len(master)))); err != nil {
		return Sealer{}, err
	}
	return Sealer{&sender{handle: handle}}, nil
}

func Import(master []byte) (Opener, error) {
	if err := initialize(); err != nil {
		return Opener{}, err
	}
	var handle *C.rspa_v1_opener
	if err := check(C.rspa_v1_opener_import(&handle, data(master), C.size_t(len(master)))); err != nil {
		return Opener{}, err
	}
	return Opener{&receiver{handle: handle}}, nil
}

func (s Sealer) Close() {
	if s.state == nil {
		return
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	C.rspa_v1_sealer_free(s.state.handle)
	s.state.handle = nil
}
func (o Opener) Close() {
	if o.state == nil {
		return
	}
	o.state.mu.Lock()
	defer o.state.mu.Unlock()
	C.rspa_v1_opener_free(o.state.handle)
	o.state.handle = nil
}

func (s Sealer) Seal(aad, clear []byte) ([]byte, error) {
	if s.state == nil || len(clear) > C.RSPA_V1_MAX_PLAINTEXT || len(aad) > C.RSPA_V1_MAX_AAD {
		return nil, Status(C.RSPA_V1_ARGUMENT)
	}
	wire := make([]byte, len(clear)+C.RSPA_V1_OVERHEAD)
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	var written C.size_t
	err := check(C.rspa_v1_seal(s.state.handle, data(aad), C.size_t(len(aad)), data(clear), C.size_t(len(clear)), data(wire), C.size_t(len(wire)), &written))
	if err != nil {
		return nil, err
	}
	return wire[:written], nil
}
func (o Opener) Open(aad, wire []byte) ([]byte, error) {
	if o.state == nil {
		return nil, Status(C.RSPA_V1_ARGUMENT)
	}
	if len(wire) < C.RSPA_V1_OVERHEAD || len(wire) > C.RSPA_V1_MAX_RECORD {
		return nil, Status(C.RSPA_V1_INVALID_RECORD)
	}
	clear := make([]byte, len(wire)-C.RSPA_V1_OVERHEAD)
	o.state.mu.RLock()
	defer o.state.mu.RUnlock()
	var written C.size_t
	err := check(C.rspa_v1_open(o.state.handle, data(aad), C.size_t(len(aad)), data(wire), C.size_t(len(wire)), data(clear), C.size_t(len(clear)), &written))
	if err != nil {
		return nil, err
	}
	return clear[:written], nil
}
