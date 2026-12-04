// Copyright 2025-2026 real-cis GmbH
// SPDX-License-Identifier: MIT

package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"
)

func selfSigned(t *testing.T, curve elliptic.Curve) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

// handshake runs a TLS handshake over an in-memory pipe and returns the client's state.
func handshake(t *testing.T, srv, cli *tls.Config) (tls.ConnectionState, error) {
	t.Helper()
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	// net.Pipe is unbuffered: unread alerts would block forever without a deadline
	deadline := time.Now().Add(5 * time.Second)
	c1.SetDeadline(deadline)
	c2.SetDeadline(deadline)
	srvErr := make(chan error, 1)
	go func() {
		s := tls.Server(c2, srv)
		err := s.Handshake()
		if err != nil {
			s.Close()
		}
		srvErr <- err
	}()
	c := tls.Client(c1, cli)
	err := c.Handshake()
	if err != nil {
		c.Close()
	}
	if sErr := <-srvErr; err == nil {
		err = sErr
	}
	return c.ConnectionState(), err
}

func nodeConfig(cert tls.Certificate) *tls.Config {
	return HardenTLS(&tls.Config{
		InsecureSkipVerify: true,
		Certificates:       []tls.Certificate{cert},
	}, PQGroups)
}

func TestNodeTLSNegotiatesHybridPQ(t *testing.T) {
	srv := nodeConfig(selfSigned(t, elliptic.P384()))
	srv.ClientAuth = tls.RequireAnyClientCert
	cli := nodeConfig(selfSigned(t, elliptic.P384()))

	state, err := handshake(t, srv, cli)
	if err != nil {
		t.Fatal(err)
	}
	if state.Version != tls.VersionTLS13 {
		t.Fatalf("version = %x, want TLS 1.3", state.Version)
	}
	if state.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("kex = %v, want X25519MLKEM768", state.CurveID)
	}
}

func TestNodeTLSRejectsClassicalKex(t *testing.T) {
	srv := nodeConfig(selfSigned(t, elliptic.P384()))
	cli := &tls.Config{InsecureSkipVerify: true, CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP384}}
	if _, err := handshake(t, srv, cli); err == nil {
		t.Fatal("classical-only client must be rejected")
	}
}

func TestNodeTLSRejectsTLS12(t *testing.T) {
	srv := nodeConfig(selfSigned(t, elliptic.P384()))
	cli := &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12}
	if _, err := handshake(t, srv, cli); err == nil {
		t.Fatal("TLS 1.2 client must be rejected")
	}
}

func TestPublicTLSFallsBackToX25519(t *testing.T) {
	srv := HardenTLS(&tls.Config{Certificates: []tls.Certificate{selfSigned(t, elliptic.P384())}}, PublicGroups)

	state, err := handshake(t, srv, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	if state.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("default client kex = %v, want X25519MLKEM768", state.CurveID)
	}

	state, err = handshake(t, srv, &tls.Config{InsecureSkipVerify: true, CurvePreferences: []tls.CurveID{tls.X25519}})
	if err != nil {
		t.Fatal(err)
	}
	if state.CurveID != tls.X25519 {
		t.Fatalf("legacy client kex = %v, want X25519", state.CurveID)
	}
}
