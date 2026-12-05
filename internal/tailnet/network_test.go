//go:build linux

package tailnet

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tailscale.com/envknob"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/netns"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/tstest/integration"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/logger"
)

// Stand in for the public certificate issuer only. The listener, client TLS
// verification, WireGuard transport, LocalAPI and admission gate are real.
func installTestCertificate(t *testing.T, n *Node, domain string) *x509.CertPool {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{domain},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pair := &ipnlocal.TLSCertKeyPair{CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), KeyPEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pair.CertPEM) {
		t.Fatal("invalid fixture certificate")
	}
	tsnet.TestHooks.LocalBackend(n.server).ForTest().ConfigureCerts(func(name string) (*ipnlocal.TLSCertKeyPair, error) {
		if name != domain {
			return nil, fmt.Errorf("unexpected certificate name %q", name)
		}
		return pair, nil
	})
	return roots
}

func openFixtureNode(t *testing.T, ctx context.Context, c Config) (*Node, *ipnstate.Status) {
	t.Helper()
	n, err := Open(c, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := n.Close(); err != nil {
			t.Error(err)
		}
	})
	st, err := n.server.Up(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := n.Status(ctx); err != nil || got.BackendState != "Running" || n.allowMembers.Load() != c.AllowMembers {
		t.Fatalf("unexpected status: %v %v", got, err)
	}
	// A selected region alone does not mean it can relay frames yet.
	sys := n.server.Sys()
	for {
		r := sys.MagicSock.Get().GetLastNetcheckReport(ctx)
		if r != nil && r.PreferredDERP != 0 && !sys.HealthTracker.Get().GetDERPRegionReceivedTime(r.PreferredDERP).IsZero() {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatalf("local DERP not ready: %v", ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
	return n, st
}

func TestIsolatedEnrollmentAndHTTPS(t *testing.T) {
	if os.Getenv("OPENREX_TEST_TAILNET") != "1" {
		t.Skip("set OPENREX_TEST_TAILNET=1 inside a disposable Linux VM with no external NIC")
	}
	// tsnet suppresses its production log uploader in test binaries. Never
	// inherit credentials, proxy settings, force-login, or a public control URL.
	for _, k := range []string{"TS_AUTHKEY", "TS_AUTH_KEY", "TS_CLIENT_SECRET", "TS_CLIENT_ID", "TS_ID_TOKEN", "TS_AUDIENCE", "TSNET_FORCE_LOGIN", "TS_CONTROL_URL", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		t.Setenv(k, "")
	}
	envknob.SetenvForTest(t, "TS_DISABLE_PORTMAPPER", "true")
	envknob.SetenvForTest(t, "TS_NO_LOGS_NO_SUPPORT", "true")
	netns.SetEnabled(false)
	t.Cleanup(func() { netns.SetEnabled(true) })
	ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
	defer cancel()
	key := rand.Text()
	control := &testcontrol.Server{
		DERPMap:        integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1"),
		DNSConfig:      &tailcfg.DNSConfig{Proxied: true},
		MagicDNSDomain: "fixture.test",
		RequireAuthKey: key,
		Logf:           logger.Discard,
	}
	control.HTTPTestServer = httptest.NewUnstartedServer(control)
	control.HTTPTestServer.Start()
	t.Cleanup(control.HTTPTestServer.Close)
	keyPath := filepath.Join(t.TempDir(), "enrollment.key")
	if err := os.WriteFile(keyPath, []byte(key+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	host := Config{Dir: filepath.Join(t.TempDir(), "state"), Hostname: "host", ControlURL: control.HTTPTestServer.URL, AuthKeyFile: keyPath}
	peerCfg := host
	peerCfg.Dir = filepath.Join(t.TempDir(), "state")
	peerCfg.Hostname = "peer"
	peer, peerStatus := openFixtureNode(t, ctx, peerCfg)
	var first *ipnstate.PeerStatus
	for _, phase := range []struct {
		name    string
		members bool
		code    int
	}{{"owner only", false, http.StatusForbidden}, {"restart allowing members", true, http.StatusOK}} {
		if !t.Run(phase.name, func(t *testing.T) {
			host.AllowMembers = phase.members
			n, st := openFixtureNode(t, ctx, host)
			if st.Self.UserID == peerStatus.Self.UserID {
				t.Fatal("fixture must enroll nodes under different owners")
			}
			if first == nil {
				first = st.Self
			} else if first.ID != st.Self.ID || first.PublicKey != st.Self.PublicKey || first.TailscaleIPs[0] != st.Self.TailscaleIPs[0] || control.NumNodes() != 2 {
				t.Fatal("restart failed to resume enrolled identity")
			}
			domain := strings.TrimSuffix(st.Self.DNSName, ".")
			roots := installTestCertificate(t, n, domain)
			serveCtx, stop := context.WithCancel(ctx)
			served := make(chan error, 1)
			listening := make(chan string, 1)
			go func() {
				served <- n.Serve(serveCtx, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "admitted") }), func(url string) { listening <- url })
			}()
			t.Cleanup(func() {
				stop()
				if err := <-served; err != nil {
					t.Error(err)
				}
			})
			endpoint := "https://" + domain
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case err := <-served:
				served <- err
				t.Fatalf("serve ended before listening: %v", err)
			case url := <-listening:
				if url != endpoint {
					t.Fatalf("listening at %s, want %s", url, endpoint)
				}
			}
			addr := net.JoinHostPort(st.TailscaleIPs[0].String(), "443")
			tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return peer.server.Dial(ctx, network, addr)
			}}
			t.Cleanup(tr.CloseIdleConnections)
			req, err := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("X-Forwarded-For", st.TailscaleIPs[0].String())
			resp, err := tr.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != phase.code || (string(body) == "admitted") != phase.members || resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 {
				t.Fatalf("unexpected HTTPS response: %d %q", resp.StatusCode, body)
			}
			if !phase.members && string(body) != "tailnet peer not admitted\n" {
				t.Fatalf("expected rejection by policy after successful WhoIs, got %q", body)
			}
		}) {
			break
		}
	}
}
