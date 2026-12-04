package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

const bridgeVersion = "2.0.2"

func usage() {
	fmt.Fprintf(os.Stderr, `pool_bridge v%s — Native userspace POOL v2 TCP-to-POOL bridge

Usage:
  pool_bridge tcp2pool <local_port> <pool_host> <pool_port> [options]
  pool_bridge --tcp-listen <local_port> --pool-dest <pool_host> [--pool-port <port>] [options]

Options:
  --listen <addr>       Local bind address (default: 127.0.0.1)
  --expect-addr <hex>   Require server to prove this 64-hex POOL v2 address
  --pins <path>         Pin store path (default: user config dir POOL/pins.json)
  --no-pin              Disable TOFU pin store checks
  --no-probe            Skip initial startup handshake check
  --service             Run as Windows service (POOLBridge)
  --version             Show version and exit
  --help                Show this help and exit

Example:
  pool_bridge tcp2pool 8787 pool.twilightparadox.com 9253
  Then open http://127.0.0.1:8787 in any browser (no extension needed).
`, bridgeVersion)
}

type bridgeConfig struct {
	localHost    string
	localPort    int
	poolHost     string
	poolPort     int
	expectAddr   string
	pinsPath     string
	pinsExplicit bool
	noPin        bool
	noProbe      bool
	serviceMode  bool
}

func parseArgs(args []string) (*bridgeConfig, bool, int) {
	cfg := &bridgeConfig{
		localHost: "127.0.0.1",
		poolPort:  PoolListenPort,
		pinsPath:  DefaultPinStorePath(),
	}

	var positional []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "-h", "--help", "help":
			usage()
			return nil, true, 0
		case "-v", "--version":
			fmt.Printf("pool_bridge %s (POOL protocol v%d)\n", bridgeVersion, PoolVersion)
			return nil, true, 0
		case "--service":
			cfg.serviceMode = true
		case "--listen":
			i++
			if i >= len(args) {
				fmt.Fprintln(os.Stderr, "--listen requires a value")
				return nil, true, 1
			}
			cfg.localHost = args[i]
		case "--expect-addr":
			i++
			if i >= len(args) {
				fmt.Fprintln(os.Stderr, "--expect-addr requires a 64-hex POOL address")
				return nil, true, 1
			}
			cfg.expectAddr = args[i]
		case "--pins":
			i++
			if i >= len(args) {
				fmt.Fprintln(os.Stderr, "--pins requires a file path")
				return nil, true, 1
			}
			cfg.pinsPath = args[i]
			cfg.pinsExplicit = true
		case "--no-pin":
			cfg.noPin = true
		case "--no-probe":
			cfg.noProbe = true
		case "--tcp-listen":
			i++
			if i >= len(args) {
				fmt.Fprintln(os.Stderr, "--tcp-listen requires a port")
				return nil, true, 1
			}
			p, err := strconv.Atoi(args[i])
			if err != nil || p < 1 || p > 65535 {
				fmt.Fprintf(os.Stderr, "invalid --tcp-listen port: %s\n", args[i])
				return nil, true, 1
			}
			cfg.localPort = p
		case "--pool-dest":
			i++
			if i >= len(args) {
				fmt.Fprintln(os.Stderr, "--pool-dest requires a host")
				return nil, true, 1
			}
			cfg.poolHost = args[i]
		case "--pool-port":
			i++
			if i >= len(args) {
				fmt.Fprintln(os.Stderr, "--pool-port requires a port")
				return nil, true, 1
			}
			p, err := strconv.Atoi(args[i])
			if err != nil || p < 1 || p > 65535 {
				fmt.Fprintf(os.Stderr, "invalid --pool-port port: %s\n", args[i])
				return nil, true, 1
			}
			cfg.poolPort = p
		default:
			if strings.HasPrefix(a, "-") {
				fmt.Fprintf(os.Stderr, "unknown flag: %s\n", a)
				usage()
				return nil, true, 1
			}
			positional = append(positional, a)
		}
	}

	if len(positional) > 0 {
		if positional[0] == "tcp2pool" {
			if len(positional) != 4 {
				fmt.Fprintln(os.Stderr, "tcp2pool requires: <local_port> <pool_host> <pool_port>")
				usage()
				return nil, true, 1
			}
			lp, err := strconv.Atoi(positional[1])
			if err != nil || lp < 1 || lp > 65535 {
				fmt.Fprintf(os.Stderr, "invalid local_port: %s\n", positional[1])
				return nil, true, 1
			}
			pp, err := strconv.Atoi(positional[3])
			if err != nil || pp < 1 || pp > 65535 {
				fmt.Fprintf(os.Stderr, "invalid pool_port: %s\n", positional[3])
				return nil, true, 1
			}
			cfg.localPort = lp
			cfg.poolHost = positional[2]
			cfg.poolPort = pp
		} else {
			fmt.Fprintf(os.Stderr, "unknown mode: %s\n", positional[0])
			usage()
			return nil, true, 1
		}
	}

	if cfg.localPort == 0 || cfg.poolHost == "" {
		usage()
		return nil, true, 1
	}
	return cfg, false, 0
}

func bridgeConn(ctx context.Context, id uint64, localConn net.Conn, remoteAddr string, opts DialOptions, logger io.Writer) {
	defer localConn.Close()
	if tcp, ok := localConn.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
	}

	dialCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	sess, err := DialPOOLv2(dialCtx, remoteAddr, opts)
	cancel()
	if err != nil {
		if logger != nil {
			fmt.Fprintf(logger, "[conn %d] POOL handshake failed: %v\n", id, err)
		}
		return
	}
	defer sess.Close()

	var lastRxUnixNano atomic.Int64
	lastRxUnixNano.Store(time.Now().UnixNano())

	rxDone := make(chan struct{})
	go func() {
		defer close(rxDone)
		for {
			chunk, err := sess.ReadData()
			if len(chunk) > 0 {
				lastRxUnixNano.Store(time.Now().UnixNano())
				if _, werr := localConn.Write(chunk); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()

	txDone := make(chan struct{})
	var txSawEOF atomic.Bool
	go func() {
		defer close(txDone)
		buf := make([]byte, 32*1024)
		for {
			n, err := localConn.Read(buf)
			if n > 0 {
				if serr := sess.Send(buf[:n]); serr != nil {
					return
				}
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					txSawEOF.Store(true)
				}
				return
			}
		}
	}()

	select {
	case <-ctx.Done():
		_ = sess.Close()
		_ = localConn.Close()
		<-rxDone
	case <-rxDone:
		_ = localConn.Close()
		<-txDone
	case <-txDone:
		if txSawEOF.Load() {
			// Wait for the server HTTP response to complete, closing if the stream goes quiet after client EOF.
			ticker := time.NewTicker(250 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					_ = sess.Close()
					return
				case <-rxDone:
					return
				case <-ticker.C:
					if time.Since(time.Unix(0, lastRxUnixNano.Load())) > 5*time.Second {
						_ = sess.Close()
						return
					}
				}
			}
		}
		_ = sess.Close()
		<-rxDone
	}
}

func runBridge(ctx context.Context, cfg *bridgeConfig, logger io.Writer, onReady func(listenAddr string)) error {
	if logger == nil {
		logger = io.Discard
	}

	var expectBytes []byte
	if cfg.expectAddr != "" {
		var err error
		expectBytes, err = ParseAddress(cfg.expectAddr)
		if err != nil {
			return fmt.Errorf("invalid --expect-addr: %w", err)
		}
	}

	var pinStore *PinStore
	if !cfg.noPin {
		pinStore = NewPinStore(cfg.pinsPath)
	}

	remoteAddr := net.JoinHostPort(cfg.poolHost, strconv.Itoa(cfg.poolPort))
	opts := DialOptions{
		ExpectAddr: expectBytes,
		PinStore:   pinStore,
		GatewayKey: remoteAddr,
	}

	if !cfg.noProbe {
		probeCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		probe, err := DialPOOLv2(probeCtx, remoteAddr, opts)
		cancel()
		if err != nil {
			return fmt.Errorf("failed to verify POOL v2 peer %s: %w", remoteAddr, err)
		}
		peer := probe.Peer()
		pinStatus := probe.PinStatus()
		_ = probe.Close()
		fmt.Fprintf(logger, "Verified POOL v2 server %s\n", remoteAddr)
		fmt.Fprintf(logger, "  Address: %s (%s)\n", peer.AddrHex, pinStatus)
		fmt.Fprintf(logger, "  AID:     %s (key event %d)\n", peer.AIDHex, peer.SN)
	}

	listenAddr := net.JoinHostPort(cfg.localHost, strconv.Itoa(cfg.localPort))
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", listenAddr, err)
	}
	defer ln.Close()

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = ln.Close()
		case <-done:
		}
	}()

	if onReady != nil {
		onReady(ln.Addr().String())
	}

	var nextID atomic.Uint64
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			continue
		}
		connID := nextID.Add(1)
		go bridgeConn(ctx, connID, c, remoteAddr, opts, logger)
	}
}

func main() {
	cfg, exitNow, exitCode := parseArgs(os.Args[1:])
	if exitNow {
		os.Exit(exitCode)
	}

	if cfg.serviceMode || isWindowsService() {
		if err := runAsWindowsService(cfg); err != nil {
			fmt.Fprintf(os.Stderr, "POOLBridge service error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	remoteAddr := net.JoinHostPort(cfg.poolHost, strconv.Itoa(cfg.poolPort))
	err := runBridge(ctx, cfg, os.Stderr, func(listenAddr string) {
		fmt.Printf("pool_bridge listening on http://%s -> POOL %s\n", listenAddr, remoteAddr)
		fmt.Println("Press Ctrl+C to stop.")
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
}
