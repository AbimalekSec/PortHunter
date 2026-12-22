//go:build !windows

package main

func setup() bool               { return true }
func tcpTable() ([]Conn, error) { return nil, nil }
func udpTable() ([]Conn, error) { return nil, nil }

type procTable struct{}

func newProcs() *procTable                    { return &procTable{} }
func (*procTable) get(p uint32) Proc          { return Proc{PID: p} }
func (*procTable) loadModules(p uint32)       {}
func (*procTable) idle([]uint32) ([]Hit, int) { return nil, 0 }
func findTraces() Traces                      { return Traces{} }
func netsh(...string) string                  { return "" }
func desktop() string                         { return "." }
func openURL(string)                          {}
