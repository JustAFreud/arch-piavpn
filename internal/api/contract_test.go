package api

import (
	"bufio"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// notOurs lists fields in the contract that qBittorrent's image reads from
// somewhere other than the control API, and where.
var notOurs = map[string]string{
	"listen_port": "qBittorrent's own preferences",
}

// contract is what qBittorrent's image asks of the control API.
type contract struct {
	requests [][2]string // method, path
	reads    []string    // JSON fields
}

// readContract reads testdata/qbittorrent-contract.txt, which
// scripts/qbt-contract.sh writes from the image's own scripts.
func readContract(t *testing.T) contract {
	t.Helper()
	f, err := os.Open("testdata/qbittorrent-contract.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var c contract
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		switch {
		case len(fields) == 0 || strings.HasPrefix(fields[0], "#"):
		case fields[0] == "request" && len(fields) == 3:
			c.requests = append(c.requests, [2]string{fields[1], fields[2]})
		case fields[0] == "reads" && len(fields) == 2:
			c.reads = append(c.reads, fields[1])
		case fields[0] == "setting" && len(fields) == 2:
			// Settings are compared by the nightly job only.
		default:
			t.Errorf("unknown line %q", sc.Text())
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if len(c.requests) == 0 {
		t.Fatal("no requests in the contract")
	}
	return c
}

// TestQBittorrentImageContract serves everything qBittorrent's image asks of
// the control API: every request is answered with a JSON object, and every
// field it reads is in an answer.
func TestQBittorrentImageContract(t *testing.T) {
	c := readContract(t)
	h := newServer(&fakeGateway{st: connected()}, nil).ControlAPI()
	answered := map[string]bool{} // every key of every answer
	for _, r := range c.requests {
		method, path := r[0], r[1]
		body := ""
		if method == "PUT" {
			body = `{"status": "running"}` // the only body it sends
		}
		code, answer := do(t, h, method, path, body)
		var keys map[string]any
		if code != 200 || json.Unmarshal([]byte(answer), &keys) != nil {
			t.Errorf("%s %s: HTTP %d %q, want 200 and a JSON object", method, path, code, answer)
		}
		for k := range keys {
			answered[k] = true
		}
	}
	for _, field := range c.reads {
		if !answered[field] && notOurs[field] == "" {
			t.Errorf("the image reads %q, which no answer has", field)
		}
	}
}
