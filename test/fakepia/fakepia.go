// Package fakepia is a fake Private Internet Access, for tests: the token and
// server-list endpoints, a WireGuard server's addKey API, and a DoH resolver.
// It has its own "PIA CA", "public CA" and list-signing key, and switches for
// the failures and hostile answers piavpn must survive.
//
// It runs in-process for unit tests (New) and as a container with a real
// WireGuard server for end-to-end tests (cmd/fakepia). It does not import
// piavpn's packages, so their tests can use it.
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
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Defaults for the fake world. The server address is a documentation
// address, which piavpn's checks treat as public.
const (
	Region   = "uk"
	ServerIP = "203.0.113.10"
)

// PIA's real host names, which the web certificate covers so that piavpn's
// normal URLs work against the fake.
var webNames = []string{"www.privateinternetaccess.com", "serverlist.piaservers.net", "doh.fakepia.test"}

// Options configure a fake PIA.
type Options struct {
	Username, Password string
	ServerIP           string   // every fake server's address
	WebIP              string   // what the web API's names resolve to; default ServerIP
	Regions            []string // region ids, each with one server named fake-<id>-1
	// RotateServers gives each region four servers, fake-<id>-1 to -4 (all
	// the same machine), and makes server-list fetches name two of them,
	// alternately 1 and 2, then 3 and 4: PIA's list names a rotating subset
	// of each region's servers (two or three of them).
	RotateServers bool
	// AddPeer is called by addKey with the client's public key. It returns
	// the client's tunnel address and the server's public key. The default
	// returns 10.13.1.2 and an all-zero key.
	AddPeer func(pub string) (peerIP, serverKey string, err error)
	// KeyDir keeps the two CAs a test build trusts and the list-signing key
	// in files there, across restarts: real PIA's keys do not change when a
	// client's host reboots, and a test build reads the anchors only when it
	// starts. Empty: new keys at every start.
	KeyDir string
}

// PIA is a fake PIA. Change the exported knobs under Lock/Unlock.
type PIA struct {
	Username, Password string

	CA       *x509.CertPool // the fake "PIA CA"; pin this instead of the real one
	PublicCA *x509.CertPool // the fake public CA, issuer of the web names
	ListKey  *rsa.PublicKey // verifies the fake server list

	sync.Mutex
	TokenStatus   int    // 0 means normal
	TokenBody     string // replaces the normal answer when set
	AddKeyStatus  int
	AddKeyBody    string
	FailRegions   map[string]bool // addKey answers 503 for servers of these regions
	WrongCert     bool            // the WireGuard API presents a certificate from an unknown CA
	PublicCert    bool            // the WireGuard API presents a public-CA certificate for every name, as a MITM might
	ServerList    []byte
	rotation      [][]byte // with RotateServers: the lists served in turn
	fetches       int
	Records       map[string][]string // DNS answers (DoH and plain): name -> IPv4 addresses
	Tokens        []string            // tokens issued
	RegisteredKey []string            // public keys sent to addKey, with the token used

	// Port forwarding. Each getSignature grants a new port (40001, 40002,
	// ...), valid for PFLifetime (default 60 days).
	SignatureStatus int    // getSignature answers this HTTP status when set
	BindStatus      int    // bindPort answers this HTTP status when set
	BindRefusal     string // bindPort answers status ERROR with this message when set
	PFLifetime      time.Duration
	PFFrom          netip.Prefix                     // when set, port-forwarding callers outside it get 403
	NextPort        uint16                           // when set, the next grant is this port (once)
	Logf            func(format string, args ...any) // port-forwarding events; nil: silent
	Binds           []uint16                         // ports bound, one entry per successful bindPort
	grants          map[string]grant                 // by payload
	granted         uint16                           // ports granted so far

	addPeer   func(pub string) (string, string, error)
	listKey   *rsa.PrivateKey
	caPEM     []byte
	pubCAPEM  []byte
	leafs     map[string]*tls.Certificate // by server name
	web       *tls.Certificate
	unrelated *tls.Certificate
	public    *tls.Certificate // public CA: "*.pvt.site" and every server name
}

// Build creates a fake PIA without starting anything.
func Build(o Options) (*PIA, error) {
	if o.ServerIP == "" {
		o.ServerIP = ServerIP
	}
	if o.WebIP == "" {
		o.WebIP = o.ServerIP
	}
	if len(o.Regions) == 0 {
		o.Regions = []string{Region}
	}
	if o.AddPeer == nil {
		o.AddPeer = func(string) (string, string, error) {
			return "10.13.1.2", base64.StdEncoding.EncodeToString(make([]byte, 32)), nil
		}
	}
	p := &PIA{
		Username: o.Username, Password: o.Password, addPeer: o.AddPeer,
		FailRegions: map[string]bool{}, Records: map[string][]string{}, leafs: map[string]*tls.Certificate{},
		grants: map[string]grant{}, PFLifetime: 60 * 24 * time.Hour,
	}
	var err error
	if p.listKey, err = listKeyIn(o.KeyDir); err != nil {
		return nil, err
	}
	p.ListKey = &p.listKey.PublicKey

	piaCA, piaKey, err := caIn(o.KeyDir, "fake PIA CA")
	if err != nil {
		return nil, err
	}
	pubCA, pubKey, err := caIn(o.KeyDir, "fake public CA")
	if err != nil {
		return nil, err
	}
	otherCA, otherKey, err := newCA("unrelated CA")
	if err != nil {
		return nil, err
	}
	p.CA, p.PublicCA = pool(piaCA), pool(pubCA)
	p.caPEM, p.pubCAPEM = pemCert(piaCA), pemCert(pubCA)

	if err := p.buildLists(o, piaCA, piaKey); err != nil {
		return nil, err
	}
	if p.unrelated, err = newLeaf(otherCA, otherKey, "fake-"+o.Regions[0]+"-1"); err != nil {
		return nil, err
	}
	publicNames := []string{"*.pvt.site"}
	for cn := range p.leafs {
		publicNames = append(publicNames, cn)
	}
	if p.public, err = newLeaf(pubCA, pubKey, publicNames...); err != nil {
		return nil, err
	}
	if p.web, err = newLeaf(pubCA, pubKey, webNames...); err != nil {
		return nil, err
	}
	for _, name := range webNames {
		p.Records[name] = []string{o.WebIP}
	}
	p.Records[DNSTestName] = []string{DNSTestAnswer}
	return p, nil
}

// DNSTestName is a name only the fake's resolvers answer, with
// DNSTestAnswer (a documentation address). A test that gets this answer
// knows its query went to the fake: through piavpn's forwarder and the
// tunnel, since no other resolver knows it.
const (
	DNSTestName   = "dns-test.fakepia.test"
	DNSTestAnswer = "192.0.2.53"
)

// TunnelResolver is the fake's own resolver inside its tunnel, given to
// clients as PIA gives its resolvers (addKey's dns_servers).
const TunnelResolver = "10.13.128.1"

// WebHandler serves the token, the server list and DoH.
func (p *PIA) WebHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/client/v2/token", p.token)
	mux.HandleFunc("GET /vpninfo/servers/v6", p.serverList)
	mux.HandleFunc("POST /dns-query", p.doh)
	return mux
}

// WGHandler serves addKey, as a WireGuard server does on port 1337.
func (p *PIA) WGHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /addKey", p.addKey)
	return mux
}

// PFHandler serves getSignature and bindPort, as a server does on port
// 19999 of its tunnel address. It presents the same certificates as
// WGHandler (use WGTLS).
func (p *PIA) PFHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /getSignature", p.getSignature)
	mux.HandleFunc("GET /bindPort", p.bindPort)
	return mux
}

type grant struct {
	signature string
	port      uint16
	expires   time.Time
}

func (p *PIA) getSignature(w http.ResponseWriter, r *http.Request) {
	p.Lock()
	defer p.Unlock()
	if !p.pfCaller(r) {
		p.logf("getSignature from %s: 403, not from inside the tunnel", r.RemoteAddr)
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if p.SignatureStatus != 0 {
		p.logf("getSignature from %s: answering %d as told", r.RemoteAddr, p.SignatureStatus)
		w.WriteHeader(p.SignatureStatus)
		return
	}
	tok := r.URL.Query().Get("token")
	if !p.knownToken(tok) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	p.granted++
	port := 40000 + p.granted
	if p.NextPort != 0 {
		port, p.NextPort = p.NextPort, 0
	}
	expires := time.Now().Add(p.PFLifetime).UTC()
	body, _ := json.Marshal(map[string]any{"token": tok, "port": port, "expires_at": expires.Format(time.RFC3339Nano)})
	payload := base64.StdEncoding.EncodeToString(body)
	sig := make([]byte, 64)
	_, _ = rand.Read(sig)
	signature := base64.StdEncoding.EncodeToString(sig)
	p.grants[payload] = grant{signature, port, expires}
	p.logf("getSignature from %s: port %d, expires %s", r.RemoteAddr, port, expires.Format(time.RFC3339))
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "OK", "payload": payload, "signature": signature})
}

func (p *PIA) bindPort(w http.ResponseWriter, r *http.Request) {
	p.Lock()
	defer p.Unlock()
	refuse := func(msg string) {
		p.logf("bindPort from %s: refused (%s)", r.RemoteAddr, msg)
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ERROR", "message": msg})
	}
	switch g, ok := p.grants[r.URL.Query().Get("payload")]; {
	case !p.pfCaller(r):
		p.logf("bindPort from %s: 403, not from inside the tunnel", r.RemoteAddr)
		w.WriteHeader(http.StatusForbidden)
	case p.BindStatus != 0:
		p.logf("bindPort from %s: answering %d as told", r.RemoteAddr, p.BindStatus)
		w.WriteHeader(p.BindStatus)
	case p.BindRefusal != "":
		refuse(p.BindRefusal)
	case !ok || g.signature != r.URL.Query().Get("signature"):
		refuse("invalid payload or signature")
	case time.Now().After(g.expires):
		refuse("port expired")
	default:
		p.logf("bindPort from %s: port %d bound", r.RemoteAddr, g.port)
		p.Binds = append(p.Binds, g.port)
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "OK", "message": "port scheduled for add"})
	}
}

func (p *PIA) logf(format string, args ...any) {
	if p.Logf != nil {
		p.Logf(format, args...)
	}
}

// pfCaller reports whether the caller may use port forwarding: with PFFrom
// set, only from inside the tunnel, as on PIA's servers.
func (p *PIA) pfCaller(r *http.Request) bool {
	if !p.PFFrom.IsValid() {
		return true
	}
	from, err := netip.ParseAddrPort(r.RemoteAddr)
	return err == nil && p.PFFrom.Contains(from.Addr().Unmap())
}

func (p *PIA) knownToken(tok string) bool {
	for _, t := range p.Tokens {
		if t == tok {
			return true
		}
	}
	return false
}

// WebTLS presents a public-CA certificate for PIA's web names.
func (p *PIA) WebTLS() *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{*p.web}, MinVersion: tls.VersionTLS12}
}

// WGTLS presents the server's PIA-CA certificate (see WrongCert and
// PublicCert).
func (p *PIA) WGTLS() *tls.Config {
	return &tls.Config{GetCertificate: p.certificate, MinVersion: tls.VersionTLS12}
}

// WriteAnchors writes what a piavpn test build trusts: the fake PIA CA, the
// fake public CA and the list key, as PEM files in dir. Each file appears
// whole (written aside, then renamed), list-key.pem last.
func (p *PIA) WriteAnchors(dir string) error {
	keyDER, err := x509.MarshalPKIXPublicKey(p.ListKey)
	if err != nil {
		return err
	}
	files := []struct {
		name string
		data []byte
	}{
		{"ca.pem", p.caPEM},
		{"public-ca.pem", p.pubCAPEM},
		{"list-key.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: keyDER})},
	}
	for _, f := range files {
		tmp := filepath.Join(dir, "."+f.name)
		if err := os.WriteFile(tmp, f.data, 0o644); err != nil { //nolint:gosec // public anchors
			return err
		}
		if err := os.Rename(tmp, filepath.Join(dir, f.name)); err != nil {
			return err
		}
	}
	return nil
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

func (p *PIA) token(w http.ResponseWriter, r *http.Request) {
	p.Lock()
	defer p.Unlock()
	if p.PFFrom.IsValid() {
		// The tests read which way each login came (PFFrom is the tunnel).
		way := "outside the tunnel"
		if p.pfCaller(r) {
			way = "through the tunnel"
		}
		p.logf("token request from %s, %s", r.RemoteAddr, way)
	}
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

// buildLists makes the regions' servers, their certificates and the signed
// server list (two lists in turn, with RotateServers).
func (p *PIA) buildLists(o Options, ca *x509.Certificate, key *ecdsa.PrivateKey) error {
	nLists, perList := 1, 1
	if o.RotateServers {
		nLists, perList = 2, 2
	}
	lists := make([][]string, nLists) // regions as listed in each list
	for _, id := range o.Regions {
		for l := range nLists {
			var wg []string
			for i := range perList {
				cn := fmt.Sprintf("fake-%s-%d", id, l*perList+i+1)
				leaf, err := newLeaf(ca, key, cn)
				if err != nil {
					return err
				}
				p.leafs[cn] = leaf
				wg = append(wg, fmt.Sprintf(`{"ip":%q,"cn":%q}`, o.ServerIP, cn))
			}
			servers := strings.Join(wg, ",")
			lists[l] = append(lists[l], fmt.Sprintf(`{"id":%q,"name":"Fake %s","dns":"%s.pvt.site","port_forward":true,"offline":false,`+
				`"servers":{"wg":[%s],"meta":[%s]}}`, id, id, id, servers, servers))
		}
	}
	for _, regions := range lists {
		p.rotation = append(p.rotation, p.Sign(`{"groups":{},"regions":[`+strings.Join(regions, ",")+`]}`))
	}
	p.ServerList = p.rotation[0]
	if !o.RotateServers {
		p.rotation = nil
	}
	return nil
}

func (p *PIA) serverList(w http.ResponseWriter, _ *http.Request) {
	p.Lock()
	defer p.Unlock()
	if len(p.rotation) > 0 {
		_, _ = w.Write(p.rotation[p.fetches%len(p.rotation)])
		p.fetches++
		return
	}
	_, _ = w.Write(p.ServerList)
}

func (p *PIA) addKey(w http.ResponseWriter, r *http.Request) {
	p.Lock()
	defer p.Unlock()
	region := strings.TrimPrefix(r.TLS.ServerName, "fake-") // fake-<region>-<n>
	if i := strings.LastIndex(region, "-"); i >= 0 {
		region = region[:i]
	}
	if p.AddKeyStatus != 0 || p.FailRegions[region] {
		w.WriteHeader(max(p.AddKeyStatus, http.StatusServiceUnavailable))
		return
	}
	tok, pub := r.URL.Query().Get("pt"), r.URL.Query().Get("pubkey")
	if !p.knownToken(tok) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	p.RegisteredKey = append(p.RegisteredKey, pub+" "+tok)
	if p.AddKeyBody != "" {
		_, _ = io.WriteString(w, p.AddKeyBody)
		return
	}
	peerIP, serverKey, err := p.addPeer(pub)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status": "OK", "server_key": serverKey, "server_port": 1337,
		"server_vip": "10.13.128.1", "peer_ip": peerIP, "peer_pubkey": pub,
		"dns_servers": []string{TunnelResolver},
	})
}

// doh answers A queries from Records, over DNS-over-HTTPS.
func (p *PIA) doh(w http.ResponseWriter, r *http.Request) {
	if r.ProtoMajor < 2 { // as Quad9 does
		w.WriteHeader(http.StatusHTTPVersionNotSupported)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
	answer, err := p.AnswerDNS(body, "doh", r.RemoteAddr)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	_, _ = w.Write(answer)
}

// AnswerDNS answers a DNS query from Records: their A records, or "no such
// name". Each query is logged with how it came (proto) and from whom, so
// tests can tell whether it came through the tunnel.
func (p *PIA) AnswerDNS(query []byte, proto, from string) ([]byte, error) {
	var parser dnsmessage.Parser
	h, err := parser.Start(query)
	if err != nil {
		return nil, err
	}
	q, err := parser.Question()
	if err != nil {
		return nil, err
	}
	name := strings.TrimSuffix(q.Name.String(), ".")
	p.Lock()
	ips := p.Records[strings.ToLower(name)]
	p.Unlock()
	if p.Logf != nil {
		p.Logf("dns: %s query for %s from %s", proto, name, from)
	}
	rcode := dnsmessage.RCodeSuccess
	if ips == nil {
		rcode = dnsmessage.RCodeNameError
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true, RCode: rcode})
	_ = b.StartQuestions()
	_ = b.Question(q)
	_ = b.StartAnswers()
	if q.Type == dnsmessage.TypeA {
		for _, s := range ips {
			a := netip.MustParseAddr(s).As4()
			_ = b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: a})
		}
	}
	return b.Finish()
}

func (p *PIA) certificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	p.Lock()
	defer p.Unlock()
	switch {
	case p.WrongCert:
		return p.unrelated, nil
	case p.PublicCert:
		return p.public, nil
	}
	if c, ok := p.leafs[hello.ServerName]; ok {
		return c, nil
	}
	return p.unrelated, nil
}

// Dial connects any ":1337" address to wg and anything else to web: tests
// use it in place of the real network.
func Dial(web, wg string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		target := web
		if strings.HasSuffix(addr, ":1337") {
			target = wg
		}
		var d net.Dialer
		return d.DialContext(ctx, network, target)
	}
}

// keptPEM returns the PEM file name in dir. If there is none yet, create
// makes its contents, which are saved first: written aside, then renamed, so
// a restart never finds half a file. With no dir, create's contents are only
// returned.
func keptPEM(dir, name string, create func() ([]byte, error)) ([]byte, error) {
	if dir == "" {
		return create()
	}
	path := filepath.Join(dir, name)
	data, err := os.ReadFile(path) //nolint:gosec // the fake's own key directory
	if err == nil || !errors.Is(err, fs.ErrNotExist) {
		return data, err
	}
	if data, err = create(); err != nil {
		return nil, err
	}
	tmp := filepath.Join(dir, "."+name)
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return nil, err
	}
	return data, os.Rename(tmp, path)
}

// listKeyIn returns the list-signing key, kept in dir (keptPEM).
func listKeyIn(dir string) (*rsa.PrivateKey, error) {
	const file = "list-signing-key.private.pem"
	data, err := keptPEM(dir, file, func() ([]byte, error) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, err
		}
		return pemKey(key)
	})
	if err != nil {
		return nil, err
	}
	blocks := pemBlocks(data)
	if len(blocks) != 1 {
		return nil, fmt.Errorf("%s: want 1 PEM block, got %d", file, len(blocks))
	}
	key, err := x509.ParsePKCS8PrivateKey(blocks[0].Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	rsaKey, ok := key.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s: not an RSA key", file)
	}
	return rsaKey, nil
}

// caIn returns the CA called name, kept in dir (keptPEM): its certificate,
// then its key.
func caIn(dir, name string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	file := strings.ReplaceAll(name, " ", "-") + ".private.pem"
	data, err := keptPEM(dir, file, func() ([]byte, error) {
		cert, key, err := newCA(name)
		if err != nil {
			return nil, err
		}
		keyPEM, err := pemKey(key)
		return append(pemCert(cert), keyPEM...), err
	})
	if err != nil {
		return nil, nil, err
	}
	blocks := pemBlocks(data)
	if len(blocks) != 2 {
		return nil, nil, fmt.Errorf("%s: want 2 PEM blocks, got %d", file, len(blocks))
	}
	cert, err := x509.ParseCertificate(blocks[0].Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", file, err)
	}
	key, err := x509.ParsePKCS8PrivateKey(blocks[1].Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", file, err)
	}
	ecKey, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, nil, fmt.Errorf("%s: not an ECDSA key", file)
	}
	return cert, ecKey, nil
}

func pemKey(key any) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func pemBlocks(data []byte) []*pem.Block {
	var blocks []*pem.Block
	for {
		var b *pem.Block
		if b, data = pem.Decode(data); b == nil {
			return blocks
		}
		blocks = append(blocks, b)
	}
}

func newCA(name string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(7 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	return cert, key, err
}

func newLeaf(ca *x509.Certificate, caKey *ecdsa.PrivateKey, names ...string) (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(7 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

func pool(c *x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(c)
	return p
}

func pemCert(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}
