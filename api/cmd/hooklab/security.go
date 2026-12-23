package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

func ioReadAll(r io.Reader) ([]byte, error) { return io.ReadAll(r) }

func signature(secret, body, algorithm string, timestamp int64) (string, error) {
	if len(secret) < 16 {
		return "", errors.New("signature secret must be at least 16 characters")
	}
	if timestamp == 0 {
		timestamp = time.Now().Unix()
	}
	mac, err := newMAC(secret, algorithm)
	if err != nil {
		return "", err
	}
	_, _ = mac.Write([]byte(strconv.FormatInt(timestamp, 10) + "." + body))
	return fmt.Sprintf("t=%d,v1=%s", timestamp, hex.EncodeToString(mac.Sum(nil))), nil
}

func verifySignature(secret, body, supplied, algorithm string, timestamp int64) (bool, error) {
	if timestamp < 1 {
		return false, errors.New("a Unix timestamp is required")
	}
	if time.Since(time.Unix(timestamp, 0)) > 5*time.Minute || time.Until(time.Unix(timestamp, 0)) > 5*time.Minute {
		return false, nil
	}
	want, err := signature(secret, body, algorithm, timestamp)
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare([]byte(want), []byte(strings.TrimSpace(supplied))) == 1, nil
}

func newMAC(secret, algorithm string) (hash.Hash, error) {
	switch strings.ToLower(algorithm) {
	case "sha256", "hmac-sha256", "":
		return hmac.New(sha256.New, []byte(secret)), nil
	case "sha512", "hmac-sha512":
		return hmac.New(sha512.New, []byte(secret)), nil
	default:
		return nil, errors.New("algorithm must be sha256 or sha512")
	}
}

type replayResult struct {
	Status     int         `json:"status"`
	StatusText string      `json:"statusText"`
	Headers    http.Header `json:"headers"`
	Body       string      `json:"body"`
	DurationMS int64       `json:"durationMs"`
	Truncated  bool        `json:"truncated"`
}

func safeReplay(ctx context.Context, method, target, body string, headers map[string]string, timeout time.Duration) (replayResult, error) {
	parsed, err := url.ParseRequestURI(target)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.User != nil {
		return replayResult{}, errors.New("replay destination must be a valid HTTP or HTTPS URL without embedded credentials")
	}
	host := parsed.Hostname()
	port := parsed.Port()
	if port == "" {
		if parsed.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addresses) == 0 {
		return replayResult{}, errors.New("replay destination could not be resolved")
	}
	for _, address := range addresses {
		if blockedAddress(address) {
			return replayResult{}, errors.New("replay to private, local, link-local, multicast, or reserved addresses is blocked")
		}
	}
	if timeout <= 0 || timeout > 30*time.Second {
		timeout = 5 * time.Second
	}
	transport := &http.Transport{Proxy: nil, DialContext: func(dctx context.Context, network, _ string) (net.Conn, error) {
		dialer := net.Dialer{Timeout: timeout}
		return dialer.DialContext(dctx, network, net.JoinHostPort(addresses[0].String(), port))
	}, TLSHandshakeTimeout: timeout, ResponseHeaderTimeout: timeout, DisableKeepAlives: true}
	client := &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	request, err := http.NewRequestWithContext(ctx, strings.ToUpper(method), parsed.String(), bytes.NewBufferString(body))
	if err != nil {
		return replayResult{}, errors.New("replay request is invalid")
	}
	for key, value := range headers {
		if strings.ContainsAny(key, "\r\n:") || strings.ContainsAny(value, "\r\n") {
			return replayResult{}, errors.New("replay header is invalid")
		}
		request.Header.Set(key, value)
	}
	started := time.Now()
	response, err := client.Do(request)
	if err != nil {
		return replayResult{}, errors.New("replay destination request failed: " + err.Error())
	}
	defer response.Body.Close()
	limited, err := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
	if err != nil {
		return replayResult{}, errors.New("replay response could not be read")
	}
	truncated := len(limited) > 1<<20
	if truncated {
		limited = limited[:1<<20]
	}
	return replayResult{Status: response.StatusCode, StatusText: response.Status, Headers: response.Header, Body: string(limited), DurationMS: time.Since(started).Milliseconds(), Truncated: truncated}, nil
}

func blockedAddress(address netip.Addr) bool {
	if address.Is4In6() {
		address = address.Unmap()
	}
	if !address.IsValid() || address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() || address.IsMulticast() || address.IsUnspecified() || !address.IsGlobalUnicast() || address.Is4() && address.As4()[0] == 0 {
		return true
	}
	for _, reserved := range []string{"100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32", "2001::/23"} {
		prefix, _ := netip.ParsePrefix(reserved)
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

func cors(allowedOrigin string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" && origin == allowedOrigin {
			w.Header().Set("Access-Control-Allow-Origin", allowedOrigin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS")
		}
		if r.Method == http.MethodOptions {
			if origin != "" && origin != allowedOrigin {
				http.Error(w, "origin is not allowed", http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type bucket struct {
	Count int
	Reset time.Time
}

var rateMu sync.Mutex
var rateBuckets = map[string]bucket{}

func rateLimit(limit int, window time.Duration, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		remote, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			remote = r.RemoteAddr
		}
		key := remote + "|" + r.URL.Path
		now := time.Now()
		rateMu.Lock()
		entry, ok := rateBuckets[key]
		if !ok || now.After(entry.Reset) {
			entry = bucket{Reset: now.Add(window)}
		}
		if entry.Count >= limit {
			retry := int(time.Until(entry.Reset).Seconds()) + 1
			rateMu.Unlock()
			w.Header().Set("Retry-After", strconv.Itoa(retry))
			fail(w, http.StatusTooManyRequests, "rate limit exceeded")
			return
		}
		entry.Count++
		rateBuckets[key] = entry
		if len(rateBuckets) > 50000 {
			for k, v := range rateBuckets {
				if now.After(v.Reset) {
					delete(rateBuckets, k)
				}
			}
		}
		rateMu.Unlock()
		next.ServeHTTP(w, r)
	})
}

func rateLimitByPath(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limit := 240
		if strings.HasPrefix(r.URL.Path, "/ingest/") {
			limit = 600
		}
		rateLimit(limit, time.Minute, next).ServeHTTP(w, r)
	})
}
