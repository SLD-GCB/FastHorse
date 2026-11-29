// Package govern 提供快马最小治理：用户校验、目的地策略、每 IP 连接数。
package govern

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"skyhorse.local/kuaima/internal/config"
)

// Govern 服务端治理状态。
type Govern struct {
	users   map[string]string
	policy  config.Policy
	denied  []*net.IPNet
	maxConn int

	maxUserConns   int
	maxUserStreams int
	handshakes     chan struct{}

	mu          sync.Mutex
	conns       map[string]int
	userConns   map[string]int
	userStreams map[string]int
}

// New 创建治理对象。
func New(cfg config.ServerConfig) *Govern {
	users := make(map[string]string, len(cfg.Users))
	for _, user := range cfg.Users {
		if user.Name == "" || user.Password == "" {
			continue
		}
		users[user.Name] = user.Password
	}
	return &Govern{
		users:          users,
		policy:         cfg.Policy,
		denied:         compileDenied(cfg.Policy.DeniedCIDRs),
		maxConn:        cfg.Guard.MaxConnectionsPerIP,
		maxUserConns:   cfg.Guard.MaxConnectionsPerUser,
		maxUserStreams: cfg.Guard.MaxStreamsPerUser,
		handshakes:     make(chan struct{}, cfg.Guard.MaxHandshakes),
		conns:          make(map[string]int),
		userConns:      make(map[string]int),
		userStreams:    make(map[string]int),
	}
}

// VerifyBasic 校验 Proxy-Authorization 的 Basic 凭据，返回用户名。
func (g *Govern) VerifyBasic(r *http.Request) (string, error) {
	value := strings.TrimSpace(r.Header.Get("Proxy-Authorization"))
	if value == "" {
		return "", fmt.Errorf("govern: missing proxy authorization")
	}
	parts := strings.SplitN(value, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Basic") {
		return "", fmt.Errorf("govern: not basic auth")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(parts[1]))
	if err != nil {
		return "", fmt.Errorf("govern: bad basic auth")
	}
	name, password, ok := strings.Cut(string(raw), ":")
	if !ok {
		return "", fmt.Errorf("govern: bad basic auth")
	}
	expected, exists := g.users[name]
	if !exists || subtle.ConstantTimeCompare([]byte(expected), []byte(password)) != 1 {
		return "", fmt.Errorf("govern: bad credentials")
	}
	return name, nil
}

// Acquire 获取一条连接配额，同时限制 IP 和用户。
func (g *Govern) Acquire(ip, user string) (func(), error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.conns[ip] >= g.maxConn {
		return nil, fmt.Errorf("govern: too many connections from %s", ip)
	}
	if g.maxUserConns > 0 && g.userConns[user] >= g.maxUserConns {
		return nil, fmt.Errorf("govern: too many connections for user %s", user)
	}
	g.conns[ip]++
	g.userConns[user]++
	return func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.conns[ip] <= 1 {
			delete(g.conns, ip)
		} else {
			g.conns[ip]--
		}
		if g.userConns[user] <= 1 {
			delete(g.userConns, user)
		} else {
			g.userConns[user]--
		}
	}, nil
}

// AcquireStream 获取一条流配额。
func (g *Govern) AcquireStream(user string) (func(), error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.maxUserStreams > 0 && g.userStreams[user] >= g.maxUserStreams {
		return nil, fmt.Errorf("govern: too many streams for user %s", user)
	}
	g.userStreams[user]++
	return func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.userStreams[user] <= 1 {
			delete(g.userStreams, user)
		} else {
			g.userStreams[user]--
		}
	}, nil
}

// AcquireHandshake 获取一个握手并发名额，非阻塞。
func (g *Govern) AcquireHandshake() (func(), bool) {
	select {
	case g.handshakes <- struct{}{}:
		return func() { <-g.handshakes }, true
	default:
		return nil, false
	}
}

// AllowTarget 检查目标是否符合策略。
func (g *Govern) AllowTarget(authority string) error {
	_, err := g.ResolveTarget(authority)
	return err
}

// ResolveTarget validates authority and returns the exact IP:port to dial.
// The resolved address is returned so callers do not resolve the hostname a
// second time (DNS rebinding would otherwise bypass the checks).
func (g *Govern) ResolveTarget(authority string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return g.ResolveTargetContext(ctx, authority)
}

func (g *Govern) ResolveTargetContext(ctx context.Context, authority string) (string, error) {
	host, portText, err := net.SplitHostPort(strings.TrimSpace(authority))
	if err != nil {
		return "", fmt.Errorf("govern: bad target %q", authority)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("govern: bad port %q", portText)
	}
	if len(g.policy.AllowedPorts) > 0 {
		allowed := false
		for _, allowedPort := range g.policy.AllowedPorts {
			if int(allowedPort) == port {
				allowed = true
				break
			}
		}
		if !allowed {
			return "", fmt.Errorf("govern: port %d not allowed", port)
		}
	}
	ips, err := resolveContext(ctx, host)
	if err != nil {
		return "", err
	}
	for _, ip := range ips {
		if err := g.checkIP(ip); err != nil {
			return "", err
		}
	}
	return net.JoinHostPort(preferredIP(ips).String(), strconv.Itoa(port)), nil
}

// preferredIP 优先选择 IPv4。部分服务器 IPv6 出口不可用，若直接使用
// DNS 返回的第一个 IPv6 地址，会在 TCP 建连阶段失败并被客户端表现为 EOF。
func preferredIP(ips []net.IP) net.IP {
	for _, ip := range ips {
		if ip.To4() != nil {
			return ip
		}
	}
	return ips[0]
}

func (g *Govern) checkIP(ip net.IP) error {
	for _, denied := range g.denied {
		if denied.Contains(ip) {
			return fmt.Errorf("govern: target %s is denied", ip)
		}
	}
	if ip.IsLoopback() && !g.policy.AllowLoopback {
		return fmt.Errorf("govern: loopback target denied")
	}
	if isPrivate(ip) && !g.policy.AllowPrivate {
		return fmt.Errorf("govern: private target denied")
	}
	return nil
}

func compileDenied(cidrs []string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, raw := range cidrs {
		_, block, err := net.ParseCIDR(strings.TrimSpace(raw))
		if err == nil {
			out = append(out, block)
		}
	}
	return out
}

func resolveContext(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("govern: resolve %s: %w", host, err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("govern: %s has no address", host)
	}
	return ips, nil
}

func isPrivate(ip net.IP) bool {
	if ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	if ip.Equal(net.IPv4bcast) {
		return true
	}
	// 100.64.0.0/10 CGNAT
	if v4 := ip.To4(); v4 != nil && v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
		return true
	}
	return false
}
