package main

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"
)

type lockedBuffer struct {
	mu  sync.Mutex
	buf []byte
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf = append(b.buf, p...)
	return len(p), nil
}

func TestParseArgsPositionalAndServiceFlags(t *testing.T) {
	cfg, exitNow, exitCode := parseArgs([]string{"tcp2pool", "8787", "pool.twilightparadox.com", "9253"})
	if exitNow || exitCode != 0 {
		t.Fatalf("unexpected exit (%v, %d)", exitNow, exitCode)
	}
	if cfg.localHost != "127.0.0.1" || cfg.localPort != 8787 || cfg.poolHost != "pool.twilightparadox.com" || cfg.poolPort != 9253 {
		t.Fatalf("unexpected positional parse result: %+v", cfg)
	}
	if cfg.serviceMode || cfg.pinsExplicit {
		t.Fatalf("expected serviceMode=false and pinsExplicit=false, got %+v", cfg)
	}

	svcArgs := []string{
		"--service",
		"--no-probe",
		"--listen", "127.0.0.1",
		"--tcp-listen", "8787",
		"--pool-dest", "pool.twilightparadox.com",
		"--pool-port", "9253",
		"--pins", `C:\ProgramData\POOL\pins.json`,
	}
	svcCfg, exitNow, exitCode := parseArgs(svcArgs)
	if exitNow || exitCode != 0 {
		t.Fatalf("unexpected exit on service args (%v, %d)", exitNow, exitCode)
	}
	if !svcCfg.serviceMode || !svcCfg.noProbe || !svcCfg.pinsExplicit {
		t.Fatalf("expected serviceMode/noProbe/pinsExplicit true, got %+v", svcCfg)
	}
	if svcCfg.localHost != "127.0.0.1" || svcCfg.localPort != 8787 || svcCfg.poolHost != "pool.twilightparadox.com" || svcCfg.poolPort != 9253 {
		t.Fatalf("unexpected service config endpoints: %+v", svcCfg)
	}
	if svcCfg.pinsPath != `C:\ProgramData\POOL\pins.json` {
		t.Fatalf("unexpected pins path: %q", svcCfg.pinsPath)
	}
}

func TestRunBridgeLifecycle(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg := &bridgeConfig{
		localHost: "127.0.0.1",
		localPort: 0,
		poolHost:  "127.0.0.1",
		poolPort:  9253,
		noPin:     true,
		noProbe:   true,
	}

	readyCh := make(chan string, 1)
	errCh := make(chan error, 1)
	var logBuf lockedBuffer

	go func() {
		errCh <- runBridge(ctx, cfg, &logBuf, func(listenAddr string) {
			readyCh <- listenAddr
		})
	}()

	var listenAddr string
	select {
	case listenAddr = <-readyCh:
	case err := <-errCh:
		t.Fatalf("runBridge exited before ready: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for runBridge onReady")
	}

	conn, err := net.DialTimeout("tcp", listenAddr, time.Second)
	if err != nil {
		t.Fatalf("failed to connect to bridge listener %s: %v", listenAddr, err)
	}
	_ = conn.Close()

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("runBridge returned unexpected error after cancel: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for runBridge to exit after cancel")
	}
}
