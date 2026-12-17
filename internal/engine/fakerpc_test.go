package engine

import (
	"context"
	"fmt"
	"strconv"
	"sync"
	"sync/atomic"

	"github.com/jolovicdev/hayduk/internal/msfrpc"
)

// fakeRPC scripts RPC responses per method. Handlers may be swapped at any
// time from tests; later calls see the new behavior.
type fakeRPC struct {
	mu       sync.Mutex
	handlers map[msfrpc.Method]func(args ...interface{}) (interface{}, error)
}

func (f *fakeRPC) Call(_ context.Context, method msfrpc.Method, args ...interface{}) (interface{}, error) {
	f.mu.Lock()
	h, ok := f.handlers[method]
	f.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("fakeRPC: no handler for %s", method)
	}
	return h(args...)
}

func (f *fakeRPC) set(method msfrpc.Method, h func(args ...interface{}) (interface{}, error)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.handlers == nil {
		f.handlers = make(map[msfrpc.Method]func(args ...interface{}) (interface{}, error))
	}
	f.handlers[method] = h
}

func (f *fakeRPC) setList(method msfrpc.Method, key string, items ...string) {
	f.set(method, func(args ...interface{}) (interface{}, error) {
		list := make([]interface{}, len(items))
		for i, it := range items {
			list[i] = it
		}
		return map[string]interface{}{key: list}, nil
	})
}

func (f *fakeRPC) setError(method msfrpc.Method, err error) {
	f.set(method, func(args ...interface{}) (interface{}, error) {
		return nil, err
	})
}

// stdFake answers the bootstrap calls every connect test needs.
func stdFake() *fakeRPC {
	f := &fakeRPC{}
	f.set(msfrpc.AuthLogin, func(args ...interface{}) (interface{}, error) {
		return map[string]interface{}{"result": "success", "token": "tok"}, nil
	})
	f.set(msfrpc.CoreVersion, func(args ...interface{}) (interface{}, error) {
		return map[string]interface{}{"version": "6.5.2", "ruby": "3.3", "api": "1.0"}, nil
	})
	f.set(msfrpc.SessionList, func(args ...interface{}) (interface{}, error) {
		return map[string]interface{}{}, nil
	})
	f.set(msfrpc.JobList, func(args ...interface{}) (interface{}, error) {
		return map[string]interface{}{}, nil
	})
	f.set(msfrpc.DbCurrentWorkspace, func(args ...interface{}) (interface{}, error) {
		return map[string]interface{}{"workspace": "default"}, nil
	})
	f.setList(msfrpc.ModuleExploits, "modules")
	f.setList(msfrpc.ModuleAuxiliary, "modules")
	f.setList(msfrpc.ModulePost, "modules")
	f.setList(msfrpc.ModulePayloads, "modules")
	f.setList(msfrpc.ModuleEncoders, "modules")
	f.setList(msfrpc.ModuleNops, "modules")
	f.setList(msfrpc.ModuleEvasion, "modules")
	f.set(msfrpc.DbHosts, okList("hosts"))
	f.set(msfrpc.DbServices, okList("services"))
	f.set(msfrpc.DbCreds, okList("creds"))
	f.set(msfrpc.DbLoots, okList("loots"))
	var consoles int32
	f.set(msfrpc.ConsoleCreate, func(args ...interface{}) (interface{}, error) {
		id := atomic.AddInt32(&consoles, 1)
		return map[string]interface{}{"id": strconv.Itoa(int(id - 1))}, nil
	})
	f.set(msfrpc.ConsoleWrite, func(args ...interface{}) (interface{}, error) {
		return map[string]interface{}{"wrote": true}, nil
	})
	// quiet console stream unless a test scripts one; without a handler the
	// console loop's errors would trip the monitor's reconnect logic
	f.set(msfrpc.ConsoleRead, func(args ...interface{}) (interface{}, error) {
		return map[string]interface{}{"data": "", "prompt": "msf > ", "busy": false}, nil
	})
	return f
}
