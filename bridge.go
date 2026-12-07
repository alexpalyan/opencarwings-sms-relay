package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const bridgeHealthFailures = 3

var bridgeHTTPClient = &http.Client{
	Timeout: 10 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

type bridgeIdentity struct {
	DeviceID string `json:"device_id"`
	Key      string `json:"encryption_key"`
}

type bridgeHook struct {
	PDU       string `json:"pdu"`
	PDULength int    `json:"pdu_length"`
}

func bridgeBase() string {
	return strings.TrimRight(*bridgeModem, "/")
}

func bridgeGet(path string, out any) error {
	resp, err := bridgeHTTPClient.Get(bridgeBase() + path)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("modem GET %s: HTTP %d", path, resp.StatusCode)
	}
	if out != nil {
		return json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(out)
	}
	return nil
}

func bridgeLoadIdentity() (bridgeIdentity, []byte, error) {
	var id bridgeIdentity
	if err := bridgeGet("/identity/"+*secret, &id); err != nil {
		return id, nil, err
	}
	key, err := hexDecodeIdentity(id.Key)
	if err != nil || id.DeviceID == "" {
		return id, nil, fmt.Errorf("modem returned invalid identity")
	}
	return id, key, nil
}

func runBridge() {
	if *secret == "" || *bridgeModem == "" {
		fmt.Println("❌ -mode bridge requires -secret and -bridge-modem")
		return
	}
	if _, err := http.NewRequest("GET", bridgeBase()+"/health", nil); err != nil {
		fmt.Printf("❌ -bridge-modem: %v\n", err)
		return
	}
	attempt := 0
	for {
		id, key, err := bridgeLoadIdentity()
		if err != nil {
			d := wsBackoff(attempt)
			attempt++
			fmt.Printf("⚠️  modem identity: %v — retrying in %s\n", err, d)
			time.Sleep(d)
			continue
		}
		conn, err := wsDial(*wsURL, id.DeviceID, *wsCA)
		if err != nil {
			d := wsBackoff(attempt)
			attempt++
			fmt.Printf("⚠️  connect: %v — retrying in %s\n", err, d)
			time.Sleep(d)
			continue
		}
		attempt = 0
		fmt.Printf("✅ bridge connected to %s\n", *wsURL)
		err = bridgeServe(conn, key)
		conn.close()
		fmt.Printf("⚠️  bridge disconnected: %v\n", err)
		time.Sleep(wsBackoff(attempt))
		attempt++
	}
}

// hexDecodeIdentity validates the modem-provided AES key without persisting it.
func hexDecodeIdentity(s string) ([]byte, error) {
	key, err := hex.DecodeString(s)
	if err != nil || len(key) != 16 {
		return nil, fmt.Errorf("invalid encryption key")
	}
	return key, nil
}

func bridgeServe(conn *wsConn, key []byte) error {
	done := make(chan struct{})
	go func() {
		interval := *wsPing
		if interval <= 0 {
			interval = 30 * time.Second
		}
		t := time.NewTicker(interval)
		defer t.Stop()
		failures := 0
		for {
			select {
			case <-done:
				return
			case <-t.C:
				if err := bridgeGet("/health", nil); err != nil {
					failures++
					fmt.Printf("⚠️  modem health failed (%d/%d): %v\n", failures, bridgeHealthFailures, err)
					if failures >= bridgeHealthFailures {
						conn.c.Close()
						return
					}
				} else {
					failures = 0
				}
			}
		}
	}()
	defer close(done)
	return wsServeHandler(conn, key, bridgeHandleWSRequest)
}

func bridgeHandleWSRequest(plain []byte) {
	var req wsRequest
	if err := json.Unmarshal(plain, &req); err != nil {
		fmt.Printf("    ❌ ws payload is not JSON: %v\n", err)
		return
	}
	switch req.Type {
	case "connect":
		fmt.Println("    ws: paired and ready")
	case "sms":
		fmt.Printf("    ⚠️  ws: text SMS ignored\n")
	case "pdu":
		info, err := decodeSubmitPDU(req.PDU)
		if err != nil {
			fmt.Printf("    ❌ ws pdu rejected: %v\n", err)
			return
		}
		length := info.atLength
		if req.Length != nil && *req.Length > 0 {
			length = *req.Length
		}
		body, _ := json.Marshal(bridgeHook{PDU: req.PDU, PDULength: length})
		for attempt := 0; attempt < 3; attempt++ {
			reqHTTP, err := http.NewRequest("POST", bridgeBase()+"/hook/"+*secret, bytes.NewReader(body))
			if err != nil {
				fmt.Printf("    ❌ modem hook request: %v\n", err)
				return
			}
			reqHTTP.Header.Set("Content-Type", "application/json")
			resp, err := bridgeHTTPClient.Do(reqHTTP)
			if err == nil {
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode < 500 {
					if resp.StatusCode >= 400 {
						fmt.Printf("    ❌ modem rejected PDU: HTTP %d\n", resp.StatusCode)
					}
					return
				}
				err = fmt.Errorf("HTTP %d", resp.StatusCode)
			}
			if attempt == 2 {
				fmt.Printf("    ❌ modem hook failed after 3 attempts: %v\n", err)
				return
			}
			time.Sleep(time.Duration(attempt+1) * time.Second)
		}
	}
}
