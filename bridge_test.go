package main

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestIdentityRouteRequiresSecretAndReturnsIdentity(t *testing.T) {
	oldSecret, oldFile := *secret, *wsIDFile
	t.Cleanup(func() { *secret, *wsIDFile = oldSecret, oldFile })
	*secret = "test-token"
	*wsIDFile = t.TempDir() + "/identity.json"
	req := &request{method: "GET", path: "/identity/test-token"}
	status, body := route(req)
	if status != "200 OK" {
		t.Fatalf("status = %q", status)
	}
	var id wsIdentity
	if err := json.Unmarshal([]byte(body), &id); err != nil || id.DeviceID == "" || len(id.Key) != 32 {
		t.Fatalf("invalid identity response %q: %v", body, err)
	}
	status, _ = route(&request{method: "GET", path: "/identity/wrong"})
	if status != "404 Not Found" {
		t.Fatalf("wrong secret status = %q", status)
	}
}

func TestIdentityPathIsRedactedInRequestLog(t *testing.T) {
	oldSecret, oldLogDir, oldReqlog := *secret, *logDir, *reqlog
	t.Cleanup(func() { *secret, *logDir, *reqlog = oldSecret, oldLogDir, oldReqlog })
	*secret, *logDir, *reqlog = "private-test-token", t.TempDir(), true
	logRequest(&request{method: "GET", path: "/identity/private-test-token", t0: time.Now()}, "200 OK")
	b, err := os.ReadFile(filepath.Join(*logDir, "reqlog.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var rec map[string]any
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), *secret) || rec["path"] != "/identity/<secret>" {
		t.Fatalf("identity path not safely redacted: %s", b)
	}
}

func TestBridgeLoadsIdentityFromModem(t *testing.T) {
	oldBase, oldSecret := *bridgeModem, *secret
	t.Cleanup(func() { *bridgeModem, *secret = oldBase, oldSecret })
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/identity/token" {
			http.Error(w, "unexpected request", http.StatusNotFound)
			return
		}
		requests.Add(1)
		io.WriteString(w, `{"device_id":"test-device","encryption_key":"30313233343536373839616263646566"}`)
	}))
	defer srv.Close()
	*bridgeModem, *secret = srv.URL, "token"
	for i := 0; i < 2; i++ {
		id, key, err := bridgeLoadIdentity()
		if err != nil || id.DeviceID != "test-device" || string(key) != "0123456789abcdef" {
			t.Fatalf("identity = %+v, key length %d, err %v", id, len(key), err)
		}
	}
	if got := requests.Load(); got != 2 {
		t.Fatalf("identity requests = %d, want 2", got)
	}
}

func TestBridgeForwardsPDUFromFakeWebSocket(t *testing.T) {
	oldBase, oldSecret, oldPing := *bridgeModem, *secret, *wsPing
	t.Cleanup(func() { *bridgeModem, *secret, *wsPing = oldBase, oldSecret, oldPing })
	var posts atomic.Int32
	modem := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/hook/token" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		var got bridgeHook
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil || got.PDU != "0001000C9183902143658700000141" || got.PDULength != 14 {
			t.Errorf("bad hook payload: %+v (%v)", got, err)
		}
		posts.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer modem.Close()
	*bridgeModem, *secret, *wsPing = modem.URL, "token", time.Hour

	key := []byte("0123456789abcdef")
	wsServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Error("hijacking unsupported")
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		accept := websocketAccept(r.Header.Get("Sec-WebSocket-Key"))
		fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)
		rw.Flush()
		frame := encryptWS(t, key, `{"type":"pdu","pdu":"0001000C9183902143658700000141","length":14}`)
		if err := writeBridgeFrame(rw, opBinary, frame); err != nil {
			t.Error(err)
		}
		rw.Flush()
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		io.Copy(io.Discard, rw)
	}))
	defer wsServer.Close()
	wsURL := "ws" + strings.TrimPrefix(wsServer.URL, "http")
	conn, err := wsDial(wsURL, "test-device", "")
	if err != nil {
		t.Fatal(err)
	}
	err = bridgeServe(conn, key)
	conn.close()
	if err == nil {
		t.Fatal("expected fake websocket close")
	}
	if got := posts.Load(); got != 1 {
		t.Fatalf("hook posts = %d, want 1", got)
	}
}

func TestBridgeHookRetriesServerErrorOnly(t *testing.T) {
	oldBase, oldSecret := *bridgeModem, *secret
	t.Cleanup(func() { *bridgeModem, *secret = oldBase, oldSecret })
	for _, tc := range []struct {
		name         string
		status, want int
	}{
		{"5xx", 503, 3}, {"4xx", 400, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.WriteHeader(tc.status)
			}))
			defer srv.Close()
			*bridgeModem, *secret = srv.URL, "token"
			bridgeHandleWSRequest([]byte(`{"type":"pdu","pdu":"0001000C9183902143658700000141","length":14}`))
			if got := int(calls.Load()); got != tc.want {
				t.Fatalf("calls = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestBridgeClosesWebSocketWhenModemHealthFails(t *testing.T) {
	oldBase, oldPing := *bridgeModem, *wsPing
	t.Cleanup(func() { *bridgeModem, *wsPing = oldBase, oldPing })
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	defer srv.Close()
	*bridgeModem, *wsPing = srv.URL, 5*time.Millisecond
	client, server := net.Pipe()
	w := &wsConn{c: client, br: bufio.NewReader(client)}
	done := make(chan error, 1)
	go func() { done <- bridgeServe(w, []byte("0123456789abcdef")) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected websocket to close")
		}
	case <-time.After(time.Second):
		t.Fatal("bridge kept websocket open after health failures")
	}
	server.Close()
}

func websocketAccept(key string) string {
	sum := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func encryptWS(t *testing.T, key []byte, text string) []byte {
	t.Helper()
	plain := []byte(text)
	pad := aes.BlockSize - len(plain)%aes.BlockSize
	for i := 0; i < pad; i++ {
		plain = append(plain, byte(pad))
	}
	iv := []byte("abcdefghijklmnop")
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext := make([]byte, len(plain))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, plain)
	return append(iv, ciphertext...)
}

func writeBridgeFrame(w io.Writer, opcode byte, payload []byte) error {
	if len(payload) > 125 {
		return fmt.Errorf("test frame too large")
	}
	header := []byte{0x80 | opcode, byte(len(payload))}
	if _, err := w.Write(header); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}
