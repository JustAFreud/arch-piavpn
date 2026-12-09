// Package fakepia is a fake Private Internet Access for tests: the token and
// server-list endpoints, a WireGuard server's addKey API, and a DoH
// resolver. It has its own "PIA CA", "public CA" and list-signing key, and
// switches for the failures and hostile answers piavpn must survive.
//
// It does not import piavpn's packages, so their tests can use it.
package fakepia

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// The fake region. Its server addresses are documentation addresses
// (public as far as piavpn's checks go); tests dial them through Dial.
const (
	Region    = "uk"
	RegionDNS = "uk-london.pvt.site"
	ServerCN  = "fake-uk-1"
	ServerIP  = "203.0.113.10"
	MetaIP    = "203.0.113.11"
)

// PIA is a running fake. Change the exported knobs under Lock/Unlock (or
// before the first request).
type PIA struct {
	Username, Password string

	CA       *x509.CertPool // the fake "PIA CA", pin this instead of the real one
	PublicCA *x509.CertPool // the fake public CA, issuer of *.pvt.site
	ListKey  *rsa.PublicKey // verifies the fake server list
	Web      *httptest.Server
	WG       *httptest.Server // addKey on what stands for port 1337

	sync.Mutex
	TokenStatus   int    // 0 means normal
	TokenBody     string // replaces the normal answer when set
	AddKeyStatus  int
	AddKeyBody    string
	WrongCert     bool // the WireGuard API presents a certificate from an unknown CA
	ServerList    []byte
	Records       map[string][]string // DoH answers: name -> IPv4 addresses
	Tokens        []string            // tokens issued
	RegisteredKey []string            // public keys sent to addKey, with the token used

	listKey  *rsa.PrivateKey
	leafs    map[string]*tls.Certificate
	unrelate *tls.Certificate
}

var quiet = log.New(io.Discard, "", 0)

// New starts a fake PIA; it stops when the test ends.
func New(t testing.TB) *PIA {
	t.Helper()
	p := &PIA{Username: "p1234567", Password: "correct horse", Records: map[string][]string{}, leafs: map[string]*tls.Certificate{}}
	var err error
	if p.listKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		t.Fatal(err)
	}
	p.ListKey = &p.listKey.PublicKey

	piaCA, piaCAKey := newCA(t, "fake PIA CA")
	pubCA, pubCAKey := newCA(t, "fake public CA")
	otherCA, otherCAKey := newCA(t, "unrelated CA")
	p.CA, p.PublicCA = pool(piaCA), pool(pubCA)
	p.leafs[ServerCN] = newLeaf(t, piaCA, piaCAKey, ServerCN)
	p.leafs[RegionDNS] = newLeaf(t, pubCA, pubCAKey, "*.pvt.site")
	p.unrelate = newLeaf(t, otherCA, otherCAKey, ServerCN)

	p.ServerList = p.Sign(fmt.Sprintf(`{"groups":{},"regions":[{"id":%q,"name":"Fake London","dns":%q,"port_forward":true,"offline":false,`+
		`"servers":{"wg":[{"ip":%q,"cn":%q}],"meta":[{"ip":%q,"cn":%q}]}}]}`, Region, RegionDNS, ServerIP, ServerCN, MetaIP, ServerCN))

	web := http.NewServeMux()
	web.HandleFunc("POST /api/client/v2/token", p.token)
	web.HandleFunc("GET /vpninfo/servers/v6", p.serverList)
	web.HandleFunc("POST /dns-query", p.doh)
	p.Web = httptest.NewUnstartedServer(web)
	p.Web.Config.ErrorLog = quiet
	p.Web.StartTLS()

	wg := http.NewServeMux()
	wg.HandleFunc("GET /addKey", p.addKey)
	p.WG = httptest.NewUnstartedServer(wg)
	p.WG.Config.ErrorLog = quiet // rejected certificates are expected in tests
	p.WG.TLS = &tls.Config{GetCertificate: p.certificate, MinVersion: tls.VersionTLS12}
	p.WG.StartTLS()

	t.Cleanup(func() { p.Web.Close(); p.WG.Close() })
	return p
}

// Sign returns body in PIA's signed server-list format, signed by ListKey.
func (p *PIA) Sign(body string) []byte {
	digest := sha256.Sum256([]byte(body))
	sig, err := rsa.SignPKCS1v15(rand.Reader, p.listKey, crypto.SHA256, digest[:])
	if err != nil {
		panic(err)
	}
	return []byte(body + "\n\n" + base64.StdEncoding.EncodeToString(sig) + "\n")
}

// Dial connects any ":1337" address to the fake WireGuard API, and anything
// else to the web server: tests use it in place of the real network.
func (p *PIA) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	target := p.Web.Listener.Addr().String()
	if strings.HasSuffix(addr, ":1337") {
		target = p.WG.Listener.Addr().String()
	}
	var d net.Dialer
	return d.DialContext(ctx, network, target)
}

func (p *PIA) token(w http.ResponseWriter, r *http.Request) {
	p.Lock()
	defer p.Unlock()
	if p.TokenStatus != 0 {
		w.WriteHeader(p.TokenStatus)
		return
	}
	if p.TokenBody != "" {
		_, _ = io.WriteString(w, p.TokenBody)
		return
	}
	if r.FormValue("username") != p.Username || r.FormValue("password") != p.Password {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	tok := fmt.Sprintf("faketoken%024d", len(p.Tokens)+1)
	p.Tokens = append(p.Tokens, tok)
	_ = json.NewEncoder(w).Encode(map[string]string{"token": tok})
}

func (p *PIA) serverList(w http.ResponseWriter, _ *http.Request) {
	p.Lock()
	defer p.Unlock()
	_, _ = w.Write(p.ServerList)
}

func (p *PIA) addKey(w http.ResponseWriter, r *http.Request) {
	p.Lock()
	defer p.Unlock()
	if p.AddKeyStatus != 0 {
		w.WriteHeader(p.AddKeyStatus)
		return
	}
	tok, pub := r.URL.Query().Get("pt"), r.URL.Query().Get("pubkey")
	known := false
	for _, t := range p.Tokens {
		known = known || t == tok
	}
	if !known {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	p.RegisteredKey = append(p.RegisteredKey, pub+" "+tok)
	if p.AddKeyBody != "" {
		_, _ = io.WriteString(w, p.AddKeyBody)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status": "OK", "server_key": base64.StdEncoding.EncodeToString(make([]byte, 32)), "server_port": 1337,
		"server_ip": ServerIP, "server_vip": "10.13.128.1", "peer_ip": "10.13.1.2", "peer_pubkey": pub,
		"dns_servers": []string{"10.0.0.243", "10.0.0.242"},
	})
}

// doh answers A queries from Records.
func (p *PIA) doh(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
	var parser dnsmessage.Parser
	h, err := parser.Start(body)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	q, err := parser.Question()
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	p.Lock()
	ips := p.Records[strings.TrimSuffix(q.Name.String(), ".")]
	p.Unlock()
	rcode := dnsmessage.RCodeSuccess
	if ips == nil {
		rcode = dnsmessage.RCodeNameError
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RCode: rcode})
	_ = b.StartQuestions()
	_ = b.Question(q)
	_ = b.StartAnswers()
	for _, s := range ips {
		a := netip.MustParseAddr(s).As4()
		_ = b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: a})
	}
	msg, _ := b.Finish()
	w.Header().Set("Content-Type", "application/dns-message")
	_, _ = w.Write(msg)
}

func (p *PIA) certificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	p.Lock()
	defer p.Unlock()
	if p.WrongCert {
		return p.unrelate, nil
	}
	if c, ok := p.leafs[hello.ServerName]; ok {
		return c, nil
	}
	return p.leafs[ServerCN], nil
}

func newCA(t testing.TB, name string) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func newLeaf(t testing.TB, ca *x509.Certificate, caKey *ecdsa.PrivateKey, dnsName string) *tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: dnsName}, DNSNames: []string{dnsName},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func pool(c *x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(c)
	return p
}
