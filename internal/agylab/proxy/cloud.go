// SPDX-License-Identifier: MIT

package proxy

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/mandiant/GoReSym/internal/agylab/inventory"
	"github.com/mandiant/GoReSym/internal/agylab/stability"
	"github.com/mandiant/GoReSym/internal/agylab/wire"
)

const (
	DefaultCloudCodeUpstream = "https://daily-cloudcode-pa.googleapis.com"
	generatePath             = "/v1internal:streamGenerateContent"
	cataloguePath            = "/v1internal:fetchAvailableModels"
	experimentsPath          = "/v1internal:listExperiments"
)

var hopByHopHeaders = map[string]bool{
	"connection":          true,
	"keep-alive":          true,
	"proxy-authenticate":  true,
	"proxy-authorization": true,
	"proxy-connection":    true,
	"te":                  true,
	"trailer":             true,
	"transfer-encoding":   true,
	"upgrade":             true,
	"host":                true,
}

// CloudProxy fronts the Cloud Code endpoint in Google login mode, forwarding Google calls
// untouched while routing `agy-ext-*` locally and recording structural inventory.
type CloudProxy struct {
	Port       int
	URL        string
	Host       string
	Upstream   *url.URL
	Provider   TokenProvider
	Slots      *SlotTable
	Stability  *stability.PromptStability
	Signatures *wire.SignatureStore
	Inventory  *inventory.Recorder
	client     *http.Client
	listener   net.Listener
	server     *http.Server

	probeMu sync.Mutex
	probes  map[string]bool
}

// StartCloudProxy binds 127.0.0.1:0 fronting upstreamOrigin (default daily-cloudcode-pa).
func StartCloudProxy(stateDir, upstreamOrigin string, provider TokenProvider) (*CloudProxy, error) {
	if upstreamOrigin == "" {
		upstreamOrigin = DefaultCloudCodeUpstream
	}
	u, err := url.Parse(upstreamOrigin)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("invalid upstream origin %q", upstreamOrigin)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	host := fmt.Sprintf("127.0.0.1:%d", port)
	cp := &CloudProxy{
		Port:       port,
		URL:        "http://" + host,
		Host:       host,
		Upstream:   u,
		Provider:   provider,
		Slots:      NewSlotTable(filepath.Join(stateDir, "native-model-slots.json")),
		Stability:  stability.NewPromptStability(filepath.Join(stateDir, stability.CatalogFileName)),
		Signatures: wire.NewSignatureStore(filepath.Join(stateDir, "native-signatures.json"), ""),
		Inventory:  inventory.NewRecorder(stateDir, "google"),
		client: &http.Client{
			Timeout: 0,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		listener:   ln,
		probes:     map[string]bool{},
	}
	cp.server = &http.Server{Handler: http.HandlerFunc(cp.ServeHTTP)}
	go func() {
		_ = cp.server.Serve(ln)
	}()
	return cp, nil
}

// Close shuts down the HTTP proxy and seals the inventory run.
func (cp *CloudProxy) Close() error {
	var err error
	if cp.server != nil {
		err = cp.server.Close()
	}
	if cp.Inventory != nil {
		_ = cp.Inventory.Close()
	}
	return err
}

// ExpectProbe registers a one-time WSL loopback probe path and returns its path.
func (cp *CloudProxy) ExpectProbe() string {
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	p := "/agy-lab-wsl-probe/" + hex.EncodeToString(rnd[:])
	cp.probeMu.Lock()
	cp.probes[p] = false
	cp.probeMu.Unlock()
	return p
}

// ProbeSeen reports whether the registered probe path has been hit.
func (cp *CloudProxy) ProbeSeen(p string) bool {
	cp.probeMu.Lock()
	defer cp.probeMu.Unlock()
	seen := cp.probes[p]
	delete(cp.probes, p)
	return seen
}

// ServeHTTP enforces Host/Origin security and routes requests (exported for SSH Proxy Gate reuse).
func (cp *CloudProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	cp.serveInternal(w, r, false)
}

// ServeForwarded handles already-authenticated requests forwarded from an internal SSH gate.
func (cp *CloudProxy) ServeForwarded(w http.ResponseWriter, r *http.Request) {
	cp.serveInternal(w, r, true)
}

func (cp *CloudProxy) serveInternal(w http.ResponseWriter, r *http.Request, fromGate bool) {
	cp.probeMu.Lock()
	if _, isProbe := cp.probes[r.URL.Path]; isProbe {
		cp.probes[r.URL.Path] = true
		cp.probeMu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	cp.probeMu.Unlock()

	if !fromGate {
		if r.Header.Get("Origin") != "" || r.Host != cp.Host {
			if cp.Inventory != nil {
				cp.Inventory.Record(r.Method, "/", "", "rejected")
			}
			writeJSONError(w, http.StatusForbidden, "Only local language servers may use this proxy")
			return
		}
	}

	if !strings.HasPrefix(r.URL.RequestURI(), "/") || strings.HasPrefix(r.URL.RequestURI(), "//") {
		if cp.Inventory != nil {
			cp.Inventory.Record(r.Method, "/", "", "rejected")
		}
		writeJSONError(w, http.StatusBadRequest, "Only Cloud Code origin-form paths are forwarded")
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBodyBytes+1))
	if err != nil || len(body) > maxRequestBodyBytes {
		if cp.Inventory != nil {
			cp.Inventory.Record(r.Method, r.URL.RequestURI(), "", "rejected")
		}
		writeJSONError(w, http.StatusRequestEntityTooLarge, "Request body exceeds proxy limit")
		return
	}

	var parsed map[string]any
	if len(body) > 0 && strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "json") {
		_ = json.Unmarshal(body, &parsed)
	}
	model, _ := parsed["model"].(string)

	if r.URL.Path == generatePath && strings.HasPrefix(model, ModelPrefix) {
		extURL := "/agy-lab-external" + r.URL.RequestURI()
		if cp.Inventory != nil {
			if reqObj, ok := parsed["request"].(map[string]any); ok {
				cp.Inventory.RecordOutline(extURL, reqObj["contents"])
			}
		}
		flusher, _ := w.(http.Flusher)
		headersSent := false
		failed, errMsg := executeExternalRoute(
			r.Context(), cp.Provider, cp.Signatures, cp.Stability, cp.Inventory,
			model, parsed, extURL, false, "",
			func(payload any) error {
				if !headersSent {
					headersSent = true
					w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
					w.Header().Set("Cache-Control", "no-cache")
					w.WriteHeader(http.StatusOK)
				}
				b, err := json.Marshal(payload)
				if err != nil {
					return err
				}
				if _, err := fmt.Fprintf(w, "data: %s\r\n\r\n", b); err != nil {
					return err
				}
				if flusher != nil {
					flusher.Flush()
				}
				return nil
			},
		)
		status := "200"
		if failed {
			status = "400"
			if !headersSent {
				writeJSONError(w, http.StatusBadRequest, errMsg)
			} else {
				errObj, _ := json.Marshal(map[string]any{"error": map[string]any{"code": 400, "message": errMsg, "status": "FAILED_PRECONDITION"}})
				_, _ = fmt.Fprintf(w, "%s\r\n\r\n", errObj)
			}
		}
		if cp.Inventory != nil {
			cp.Inventory.Record(r.Method, extURL, model, status)
		}
		return
	}

	if len(body) > 0 && parsed != nil && cp.Inventory != nil {
		cp.Inventory.SampleRequest(r.Method, r.URL.RequestURI(), parsed)
	}
	cp.forwardUpstream(w, r, body, model)
}

func (cp *CloudProxy) forwardUpstream(w http.ResponseWriter, r *http.Request, body []byte, model string) {
	targetURL := cp.Upstream.Scheme + "://" + cp.Upstream.Host + r.URL.RequestURI()
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL, bytes.NewReader(body))
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	for k, vals := range r.Header {
		if hopByHopHeaders[strings.ToLower(k)] {
			continue
		}
		for _, v := range vals {
			outReq.Header.Add(k, v)
		}
	}
	outReq.Host = cp.Upstream.Host

	resp, err := cp.client.Do(outReq)
	if err != nil {
		if cp.Inventory != nil {
			cp.Inventory.Record(r.Method, r.URL.RequestURI(), model, "upstream-error")
		}
		writeJSONError(w, http.StatusBadGateway, "Cloud endpoint unreachable: "+err.Error())
		return
	}
	defer resp.Body.Close()

	needsRewrite := resp.StatusCode == http.StatusOK && (r.URL.Path == cataloguePath || r.URL.Path == experimentsPath)
	if needsRewrite {
		respBytes, err := io.ReadAll(io.LimitReader(resp.Body, inventory.MaxSample+1))
		if err != nil || len(respBytes) > inventory.MaxSample {
			if cp.Inventory != nil {
				cp.Inventory.Record(r.Method, r.URL.RequestURI(), model, "502")
			}
			writeJSONError(w, http.StatusBadGateway, "Cloud response exceeds proxy limit")
			return
		}
		if cp.Inventory != nil {
			cp.Inventory.SampleResponse(r.Method, r.URL.RequestURI(), respBytes, resp.Header.Get("Content-Encoding"))
			cp.Inventory.Record(r.Method, r.URL.RequestURI(), model, strconv.Itoa(resp.StatusCode))
		}
		var doc map[string]any
		if json.Unmarshal(respBytes, &doc) == nil {
			if r.URL.Path == cataloguePath {
				doc = InjectCatalogue(doc, cp.Provider.ListConnections(), cp.Slots)
			} else if r.URL.Path == experimentsPath {
				doc = RewriteExperiments(doc, cp.Provider.ListConnections())
			}
			if rewritten, err := json.Marshal(doc); err == nil {
				copyHeaders(w.Header(), resp.Header, true)
				w.Header().Set("Content-Length", strconv.Itoa(len(rewritten)))
				w.WriteHeader(resp.StatusCode)
				_, _ = w.Write(rewritten)
				return
			}
		}
		copyHeaders(w.Header(), resp.Header, false)
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(respBytes)
		return
	}

	if cp.Inventory != nil {
		cp.Inventory.Record(r.Method, r.URL.RequestURI(), model, strconv.Itoa(resp.StatusCode))
	}
	copyHeaders(w.Header(), resp.Header, false)
	w.WriteHeader(resp.StatusCode)
	if inventory.WantsResponse(r.URL.RequestURI()) {
		var sample bytes.Buffer
		tee := io.TeeReader(resp.Body, &limitedWriter{buf: &sample, max: inventory.MaxSample})
		_, _ = io.Copy(w, tee)
		if cp.Inventory != nil && sample.Len() <= inventory.MaxSample {
			cp.Inventory.SampleResponse(r.Method, r.URL.RequestURI(), sample.Bytes(), resp.Header.Get("Content-Encoding"))
		}
		return
	}
	flusher, _ := w.(http.Flusher)
	buf := make([]byte, 32*1024)
	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			_, _ = w.Write(buf[:n])
			if flusher != nil {
				flusher.Flush()
			}
		}
		if readErr != nil {
			break
		}
	}
}

type limitedWriter struct {
	buf *bytes.Buffer
	max int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.buf.Len()+len(p) <= l.max {
		l.buf.Write(p)
	}
	return len(p), nil
}

func copyHeaders(dst, src http.Header, dropEncodingAndLength bool) {
	for k, vals := range src {
		lk := strings.ToLower(k)
		if hopByHopHeaders[lk] {
			continue
		}
		if dropEncodingAndLength && (lk == "content-encoding" || lk == "content-length") {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}
