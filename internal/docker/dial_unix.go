//go:build !windows

package docker

import (
	"context"
	"net"
	"strings"
	"time"
)

func dialDockerEndpoint(ctx context.Context, endpoint string, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	if strings.HasPrefix(endpoint, "tcp://") {
		return d.DialContext(ctx, "tcp", strings.TrimPrefix(endpoint, "tcp://"))
	}
	return d.DialContext(ctx, "unix", endpoint)
}
