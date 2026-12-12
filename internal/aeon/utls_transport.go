package aeon

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
	"golang.org/x/net/proxy"
)

// utlsClient executes outbound HTTPS requests using a Chromium/Electron uTLS ClientHello
// (HelloChrome_Auto) with full HTTP/2 multiplexing and HTTP/1.1 fallback, plus HTTP/SOCKS5 proxy support.
type utlsClient struct {
	mu           sync.Mutex
	h2Conns      map[string]*http2.ClientConn
	h2Transport  *http2.Transport
	plainHTTP    *http.Transport
	insecureTest bool // only enabled in local httptest unit tests with self-signed certs
}

func newUTLSClient() *utlsClient {
	return &utlsClient{
		h2Conns: map[string]*http2.ClientConn{},
		h2Transport: &http2.Transport{
			ReadIdleTimeout: 30 * time.Second,
			PingTimeout:     15 * time.Second,
		},
		plainHTTP: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: 20 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			ForceAttemptHTTP2:     false,
			MaxIdleConns:          32,
			IdleConnTimeout:       90 * time.Second,
			ResponseHeaderTimeout: 60 * time.Second,
		},
	}
}

func (c *utlsClient) resolveProxyURL(explicitProxy string, target *url.URL) (*url.URL, error) {
	raw := strings.TrimSpace(explicitProxy)
	if raw == "" {
		// Respect standard environment proxy variables (HTTPS_PROXY, HTTP_PROXY, ALL_PROXY, NO_PROXY).
		req := &http.Request{URL: target}
		p, err := http.ProxyFromEnvironment(req)
		if err != nil {
			return nil, err
		}
		if p != nil {
			return p, nil
		}
		if allP := firstNonEmpty(os.Getenv("ALL_PROXY"), os.Getenv("all_proxy")); allP != "" {
			raw = allP
		} else {
			return nil, nil
		}
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	return url.Parse(raw)
}

func (c *utlsClient) dialRawTCP(ctx context.Context, targetAddr string, proxyURL *url.URL) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 20 * time.Second, KeepAlive: 30 * time.Second}
	if proxyURL == nil {
		return dialer.DialContext(ctx, "tcp", targetAddr)
	}

	scheme := strings.ToLower(proxyURL.Scheme)
	switch scheme {
	case "socks5", "socks5h":
		var auth *proxy.Auth
		if proxyURL.User != nil {
			pw, _ := proxyURL.User.Password()
			auth = &proxy.Auth{User: proxyURL.User.Username(), Password: pw}
		}
		sd, err := proxy.SOCKS5("tcp", proxyURL.Host, auth, dialer)
		if err != nil {
			return nil, fmt.Errorf("socks5 proxy init failed: %w", err)
		}
		if cd, ok := sd.(proxy.ContextDialer); ok {
			return cd.DialContext(ctx, "tcp", targetAddr)
		}
		return sd.Dial("tcp", targetAddr)

	case "http", "https":
		proxyHost := proxyURL.Host
		if !strings.Contains(proxyHost, ":") {
			if scheme == "https" {
				proxyHost += ":443"
			} else {
				proxyHost += ":80"
			}
		}
		conn, err := dialer.DialContext(ctx, "tcp", proxyHost)
		if err != nil {
			return nil, fmt.Errorf("proxy dial failed: %w", err)
		}
		if scheme == "https" {
			hostOnly, _, _ := net.SplitHostPort(proxyHost)
			tlsConn := tls.Client(conn, &tls.Config{ServerName: hostOnly})
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				_ = conn.Close()
				return nil, fmt.Errorf("proxy TLS handshake failed: %w", err)
			}
			conn = tlsConn
		}
		// Send HTTP CONNECT tunnel request.
		var reqBuf strings.Builder
		reqBuf.WriteString("CONNECT ")
		reqBuf.WriteString(targetAddr)
		reqBuf.WriteString(" HTTP/1.1\r\nHost: ")
		reqBuf.WriteString(targetAddr)
		reqBuf.WriteString("\r\nUser-Agent: ")
		reqBuf.WriteString(CodexUserAgent)
		reqBuf.WriteString("\r\n")
		if proxyURL.User != nil {
			pw, _ := proxyURL.User.Password()
			cred := base64.StdEncoding.EncodeToString([]byte(proxyURL.User.Username() + ":" + pw))
			reqBuf.WriteString("Proxy-Authorization: Basic ")
			reqBuf.WriteString(cred)
			reqBuf.WriteString("\r\n")
		}
		reqBuf.WriteString("\r\n")
		if _, err := conn.Write([]byte(reqBuf.String())); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("proxy CONNECT write failed: %w", err)
		}
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("proxy CONNECT read failed: %w", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			_ = conn.Close()
			return nil, fmt.Errorf("proxy CONNECT rejected with HTTP %d", resp.StatusCode)
		}
		if br.Buffered() > 0 {
			return &bufferedConn{Conn: conn, r: br}, nil
		}
		return conn, nil

	default:
		return nil, fmt.Errorf("unsupported proxy scheme: %s", proxyURL.Scheme)
	}
}

type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

func (c *utlsClient) dialUTLS(ctx context.Context, addr, serverName string, proxyURL *url.URL) (*utls.UConn, error) {
	rawConn, err := c.dialRawTCP(ctx, addr, proxyURL)
	if err != nil {
		return nil, err
	}
	uCfg := &utls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: c.insecureTest,
	}
	uConn := utls.UClient(rawConn, uCfg, utls.HelloChrome_Auto)
	if err := uConn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	return uConn, nil
}

func canonicalHostPort(u *url.URL) (addr, serverName string) {
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if strings.EqualFold(u.Scheme, "https") {
			port = "443"
		} else {
			port = "80"
		}
	}
	return net.JoinHostPort(host, port), host
}

func (c *utlsClient) roundTrip(req *http.Request, explicitProxy string) (*http.Response, error) {
	if !strings.EqualFold(req.URL.Scheme, "https") {
		return c.plainHTTP.RoundTrip(req)
	}

	proxyURL, err := c.resolveProxyURL(explicitProxy, req.URL)
	if err != nil {
		return nil, err
	}
	addr, serverName := canonicalHostPort(req.URL)
	poolKey := addr
	if proxyURL != nil {
		poolKey = proxyURL.String() + "|" + addr
	}

	// 1. Fast path: reuse an active HTTP/2 ClientConn for this host/proxy.
	c.mu.Lock()
	cc := c.h2Conns[poolKey]
	if cc != nil && !cc.CanTakeNewRequest() {
		delete(c.h2Conns, poolKey)
		cc = nil
	}
	c.mu.Unlock()

	if cc != nil {
		resp, err := cc.RoundTrip(req)
		if err == nil {
			return resp, nil
		}
		// Evict stale h2 connection and fall through to fresh dial if request body wasn't consumed.
		c.mu.Lock()
		if c.h2Conns[poolKey] == cc {
			delete(c.h2Conns, poolKey)
		}
		c.mu.Unlock()
		if req.GetBody == nil && req.Body != nil {
			return nil, err
		}
		if req.GetBody != nil {
			if freshBody, gerr := req.GetBody(); gerr == nil {
				req = req.Clone(req.Context())
				req.Body = freshBody
			}
		}
	}

	// 2. Fresh Chromium/Electron uTLS handshake.
	uConn, err := c.dialUTLS(req.Context(), addr, serverName, proxyURL)
	if err != nil {
		return nil, err
	}

	if uConn.ConnectionState().NegotiatedProtocol == http2.NextProtoTLS {
		newCC, err := c.h2Transport.NewClientConn(uConn)
		if err != nil {
			_ = uConn.Close()
			return nil, err
		}
		c.mu.Lock()
		if old := c.h2Conns[poolKey]; old == nil || !old.CanTakeNewRequest() {
			c.h2Conns[poolKey] = newCC
		}
		c.mu.Unlock()
		return newCC.RoundTrip(req)
	}

	// HTTP/1.1 fallback over the already-handshaked uTLS connection.
	used := false
	oneShot := &http.Transport{
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			if used {
				return nil, errors.New("one-shot uTLS connection already consumed")
			}
			used = true
			return uConn, nil
		},
		DisableKeepAlives: true,
	}
	resp, err := oneShot.RoundTrip(req)
	if err != nil {
		_ = uConn.Close()
		return nil, err
	}
	return resp, nil
}

var errResponseTooLarge = errors.New("upstream response body exceeded maximum allowed bytes")

func (c *utlsClient) doUnary(ctx context.Context, method, rawURL string, headers http.Header, body []byte, explicitProxy string) (hostHTTPResponse, error) {
	return c.doUnaryWithLimit(ctx, method, rawURL, headers, body, explicitProxy, 16*1024*1024)
}

func (c *utlsClient) doUnaryWithLimit(ctx context.Context, method, rawURL string, headers http.Header, body []byte, explicitProxy string, maxBytes int) (hostHTTPResponse, error) {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, bytes.NewReader(body))
	if err != nil {
		return hostHTTPResponse{}, err
	}
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(body)), nil
	}
	for k, vals := range headers {
		req.Header[k] = append([]string(nil), vals...)
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", CodexUserAgent)
	}

	resp, err := c.roundTrip(req, explicitProxy)
	if err != nil {
		return hostHTTPResponse{}, err
	}
	defer resp.Body.Close()

	if maxBytes <= 0 {
		maxBytes = 16 * 1024 * 1024
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxBytes)+1))
	if err != nil {
		return hostHTTPResponse{}, err
	}
	if len(data) > maxBytes {
		return hostHTTPResponse{}, fmt.Errorf("%w (%d bytes)", errResponseTooLarge, maxBytes)
	}
	return hostHTTPResponse{
		StatusCode: resp.StatusCode,
		Headers:    resp.Header.Clone(),
		Body:       data,
	}, nil
}

type utlsStreamHandle struct {
	body   io.ReadCloser
	cancel context.CancelFunc
}

func (c *utlsClient) openStream(ctx context.Context, method, rawURL string, headers http.Header, body []byte, explicitProxy string) (int, http.Header, *utlsStreamHandle, error) {
	sctx, cancel := context.WithCancel(ctx)
	req, err := http.NewRequestWithContext(sctx, method, rawURL, bytes.NewReader(body))
	if err != nil {
		cancel()
		return 0, nil, nil, err
	}
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(body)), nil
	}
	for k, vals := range headers {
		req.Header[k] = append([]string(nil), vals...)
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", CodexUserAgent)
	}

	resp, err := c.roundTrip(req, explicitProxy)
	if err != nil {
		cancel()
		return 0, nil, nil, err
	}
	return resp.StatusCode, resp.Header.Clone(), &utlsStreamHandle{
		body:   resp.Body,
		cancel: cancel,
	}, nil
}
