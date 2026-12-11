package networkfilter

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"

	"github.com/takutakahashi/nfa/pkg/policy"
)

// domainsResponse is the JSON body returned by GET /domains.
type domainsResponse struct {
	Allowed []string `json:"allowed"`
	Denied  []string `json:"denied"`
}

// ControlServer exposes a minimal HTTP API on a TCP or Unix domain socket listener.
//
//   - POST /enable-policy — activate the configured filter (idempotent)
//   - POST /policy        — replace the configured filter
//   - GET  /domains       — return domains the proxy has actually allowed and denied
type ControlServer struct {
	proxy                  *Proxy
	store                  policy.Store
	directAllowlistUpdater DirectAllowlistUpdater
	dnsResolver            *DNSResolver
	controlToken           string
}

func (c *ControlServer) SetDNSResolver(resolver *DNSResolver) { c.dnsResolver = resolver }

// SetControlToken requires an exact Bearer token on every control API route.
// An empty token preserves the unauthenticated behavior for local-only users.
func (c *ControlServer) SetControlToken(token string) { c.controlToken = token }

// NewControlServer creates a ControlServer that operates on the given proxy.
func NewControlServer(proxy *Proxy, stores ...policy.Store) *ControlServer {
	var store policy.Store
	if len(stores) > 0 {
		store = stores[0]
	}
	return &ControlServer{proxy: proxy, store: store}
}

// DirectAllowlistUpdater applies direct TCP allowlist changes to the runtime.
type DirectAllowlistUpdater interface {
	UpdateDirectAllowlist([]string) error
}

// SetDirectAllowlistUpdater configures runtime direct TCP allowlist updates.
func (c *ControlServer) SetDirectAllowlistUpdater(updater DirectAllowlistUpdater) {
	c.directAllowlistUpdater = updater
}

// Run starts the HTTP control server on lis and blocks until lis is closed.
func (c *ControlServer) Run(lis net.Listener) error {
	srv := &http.Server{Handler: c.Handler()}
	log.Printf("[nfa] control server listening on %s", lis.Addr())
	return srv.Serve(lis)
}

// Handler returns the HTTP handler for the control API.
func (c *ControlServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /enable-policy", func(w http.ResponseWriter, _ *http.Request) {
		c.proxy.EnablePolicy()
		if c.dnsResolver != nil {
			c.dnsResolver.EnablePolicy()
		}
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintln(w, "policy enabled")
	})
	mux.HandleFunc("POST /policy", func(w http.ResponseWriter, r *http.Request) {
		var pol policy.Policy
		if err := json.NewDecoder(r.Body).Decode(&pol); err != nil {
			http.Error(w, fmt.Sprintf("decode policy: %v", err), http.StatusBadRequest)
			return
		}
		if pol.CanaryDomain != "" && pol.CanaryDomain != policy.CanaryDomain {
			http.Error(w, "unsupported canary domain", http.StatusBadRequest)
			return
		}
		if c.store != nil {
			if err := c.store.Save(pol); err != nil {
				http.Error(w, fmt.Sprintf("persist policy: %v", err), http.StatusInternalServerError)
				return
			}
		}
		if c.directAllowlistUpdater != nil {
			if err := c.directAllowlistUpdater.UpdateDirectAllowlist(pol.Allowed); err != nil {
				http.Error(w, fmt.Sprintf("update direct allowlist: %v", err), http.StatusInternalServerError)
				return
			}
		}
		filter := newFilterFromPolicy(pol)
		c.proxy.SetPolicy(filter)
		if c.dnsResolver != nil {
			c.dnsResolver.SetPolicy(filter)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(policy.ApplyResponse{
			Fingerprint:  policy.Fingerprint(pol),
			CanaryDomain: pol.CanaryDomain,
		})
	})
	mux.HandleFunc("GET /domains", func(w http.ResponseWriter, _ *http.Request) {
		allowed, denied := c.proxy.log.snapshot()
		resp := domainsResponse{
			Allowed: allowed,
			Denied:  denied,
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c.controlToken != "" {
			provided := r.Header.Get("Authorization")
			expected := "Bearer " + c.controlToken
			if len(provided) != len(expected) || subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) != 1 {
				w.Header().Set("WWW-Authenticate", "Bearer")
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}

func newFilterFromPolicy(req policy.Policy) *Filter {
	var filter *Filter
	switch {
	case len(req.Allowed) > 0:
		if req.CountMode {
			filter = NewCountAllowlistFilter(req.Allowed)
		} else {
			filter = NewAllowlistFilter(req.Allowed)
		}
	case len(req.Denied) > 0:
		if req.CountMode {
			filter = NewCountFilter(req.Denied)
		} else {
			filter = NewFilter(req.Denied)
		}
	default:
		if req.CountMode {
			filter = NewCountAllowlistFilter(nil)
		} else {
			filter = NewAllowlistFilter(nil)
		}
	}
	filter.SetCanaryDomain(req.CanaryDomain)
	return filter
}
