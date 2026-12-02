package upstream

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/bata94/northstar/dns"
)

type DoQClient struct {
	tlsConf *tls.Config
	addr    string
	timeout time.Duration
}

func NewDoQClient(addr string, tlsServerName string, timeout int) *DoQClient {
	serverName := tlsServerName
	if serverName == "" {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			serverName = addr
		} else {
			serverName = host
		}
	}
	return &DoQClient{
		tlsConf: &tls.Config{
			ServerName: serverName,
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"doq"},
		},
		addr:    addr,
		timeout: time.Duration(timeout) * time.Second,
	}
}

func (d *DoQClient) Query(ctx context.Context, msg *dns.Message) (*dns.Message, error) {
	packed := msg.Pack()

	conn, err := quic.DialAddr(ctx, d.addr, d.tlsConf, &quic.Config{
		HandshakeIdleTimeout: d.timeout,
	})
	if err != nil {
		return nil, fmt.Errorf("doq dial: %w", err)
	}
	defer func() {
		if err := conn.CloseWithError(0, ""); err != nil {
			slog.Debug("doq close connection error", "addr", d.addr, "error", err)
		}
	}()

	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, fmt.Errorf("doq open stream: %w", err)
	}
	defer func() {
		if err := stream.Close(); err != nil {
			slog.Debug("doq close stream error", "addr", d.addr, "error", err)
		}
	}()

	if err := stream.SetWriteDeadline(time.Now().Add(d.timeout)); err != nil {
		slog.Debug("doq set write deadline error", "addr", d.addr, "error", err)
	}

	if err := dns.WriteMessageTCP(stream, packed); err != nil {
		return nil, fmt.Errorf("doq write: %w", err)
	}

	if err := stream.SetReadDeadline(time.Now().Add(d.timeout)); err != nil {
		slog.Debug("doq set read deadline error", "addr", d.addr, "error", err)
	}

	buf, err := dns.ReadMessageTCP(stream)
	if err != nil {
		return nil, fmt.Errorf("doq read: %w", err)
	}

	var reply dns.Message
	if err := reply.Parse(buf); err != nil {
		return nil, fmt.Errorf("doq parse: %w", err)
	}

	return &reply, nil
}
