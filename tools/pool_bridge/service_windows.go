//go:build windows

package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sys/windows/svc"
)

const windowsBridgeServiceName = "POOLBridge"

type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

func isWindowsService() bool {
	isSvc, err := svc.IsWindowsService()
	return err == nil && isSvc
}

func defaultServiceDataDir() string {
	dir := os.Getenv("ProgramData")
	if dir == "" {
		dir = `C:\ProgramData`
	}
	return filepath.Join(dir, "POOL")
}

type poolBridgeService struct {
	cfg    *bridgeConfig
	logger io.Writer
}

func (s *poolBridgeService) Execute(args []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	changes <- svc.Status{State: svc.StartPending}

	svcCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	readyCh := make(chan string, 1)
	errCh := make(chan error, 1)

	go func() {
		errCh <- runBridge(svcCtx, s.cfg, s.logger, func(addr string) {
			select {
			case readyCh <- addr:
			default:
			}
		})
	}()

	var listenAddr string
startupLoop:
	for {
		select {
		case addr := <-readyCh:
			listenAddr = addr
			break startupLoop
		case err := <-errCh:
			if err != nil {
				fmt.Fprintf(s.logger, "POOLBridge startup failed: %v\n", err)
			}
			return false, 1
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				changes <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-errCh:
				case <-time.After(5 * time.Second):
				}
				return false, 0
			}
		}
	}

	remoteAddr := net.JoinHostPort(s.cfg.poolHost, strconv.Itoa(s.cfg.poolPort))
	fmt.Fprintf(s.logger, "%s started: http://%s -> POOL %s (pins: %s)\n",
		windowsBridgeServiceName, listenAddr, remoteAddr, s.cfg.pinsPath)

	const cmdsAccepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}

	for {
		select {
		case err := <-errCh:
			if err != nil {
				fmt.Fprintf(s.logger, "%s exited with error: %v\n", windowsBridgeServiceName, err)
				return false, 1
			}
			return false, 0
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				changes <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-errCh:
				case <-time.After(5 * time.Second):
				}
				fmt.Fprintf(s.logger, "%s stopped\n", windowsBridgeServiceName)
				return false, 0
			}
		}
	}
}

func runAsWindowsService(cfg *bridgeConfig) error {
	// Never block or fail SCM service start on an outbound network probe.
	cfg.noProbe = true

	dataDir := defaultServiceDataDir()
	if !cfg.pinsExplicit && !cfg.noPin {
		cfg.pinsPath = filepath.Join(dataDir, "pins.json")
	}

	var logWriter io.Writer = io.Discard
	if err := os.MkdirAll(dataDir, 0o755); err == nil {
		if f, err := os.OpenFile(filepath.Join(dataDir, "bridge.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); err == nil {
			defer f.Close()
			logWriter = &syncWriter{w: f}
		}
	}

	return svc.Run(windowsBridgeServiceName, &poolBridgeService{
		cfg:    cfg,
		logger: logWriter,
	})
}
