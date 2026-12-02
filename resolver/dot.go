package resolver

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/bata94/northstar/cache"
	"github.com/bata94/northstar/config"
	"github.com/bata94/northstar/metrics"
	"github.com/bata94/northstar/upstream"
)

func ServeDOT(ctx context.Context, addr string, tlscfg *tls.Config, group *upstream.Group, c cache.Cache, runtimeCfg *config.RuntimeConfig, m *metrics.Metrics) error {
	tcpListener, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	defer func() {
		if err := tcpListener.Close(); err != nil {
			slog.Error("DoT listener close error", "error", err)
		}
	}()

	slog.Warn("DoT server listening", "addr", addr)

	iteration := func(wg *sync.WaitGroup) error {
		tcpLn := tcpListener.(*net.TCPListener)
		if err := tcpLn.SetDeadline(time.Now().Add(time.Second)); err != nil {
			slog.Error("Failed to set DoT accept deadline", "error", err)
			return nil
		}

		tcpConn, err := tcpLn.Accept()
		if err != nil {
			return err
		}

		// Bound the handshake so a client that connects but never completes
		// TLS cannot stall the whole accept loop (and with it all DoT clients).
		if err := tcpConn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
			slog.Error("Failed to set DoT handshake deadline", "error", err)
			if cerr := tcpConn.Close(); cerr != nil {
				slog.Debug("DoT connection close error", "error", cerr)
			}
			return nil
		}

		tlsConn := tls.Server(tcpConn, tlscfg)
		if err := tlsConn.Handshake(); err != nil {
			slog.Debug("DoT handshake failed", "error", err)
			if cerr := tcpConn.Close(); cerr != nil {
				slog.Debug("DoT connection close error", "error", cerr)
			}
			return nil
		}

		// Handshake complete: clear the deadline; per-connection read/write
		// deadlines are set by the connection handler.
		if err := tcpConn.SetDeadline(time.Time{}); err != nil {
			slog.Debug("Failed to clear DoT handshake deadline", "error", err)
		}

		wg.Add(1)
		go func() {
			defer wg.Done()
			safeHandle("dot", m, func() {
				handleTCPConnection(ctx, tlsConn, group, c, runtimeCfg, m)
			})
		}()
		return nil
	}

	return serveLoop(ctx, iteration, "Draining DoT connections...", "DoT drain timeout, forcing shutdown")
}
