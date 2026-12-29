package cmd

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	sigilscrypto "github.com/dusto/sigils/internal/crypto"
)

type oidcDiscoveryDoc struct {
	Issuer                      string `json:"issuer"`
	AuthorizationEndpoint       string `json:"authorization_endpoint"`
	TokenEndpoint               string `json:"token_endpoint"`
	DeviceAuthorizationEndpoint string `json:"device_authorization_endpoint"`
}

type oidcTokenResponse struct {
	AccessToken      string `json:"access_token"`
	IDToken          string `json:"id_token"`
	RefreshToken     string `json:"refresh_token"`
	TokenType        string `json:"token_type"`
	ExpiresIn        int    `json:"expires_in"`
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

type oidcDeviceAuthResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

// OIDCLoginOptions configures OIDC PKCE (RFC 7636) or Device Authorization Grant (RFC 8628) login.
type OIDCLoginOptions struct {
	Issuer     string
	ClientID   string
	Scopes     []string
	DeviceFlow bool
	ListenAddr string
	NoBrowser  bool
	HTTPClient *http.Client
	Out        io.Writer
	// OnAuthorizeURL is an optional hook invoked with the PKCE authorization URL (useful for tests/automation).
	OnAuthorizeURL func(authURL string)
}

func newLoginCmd(gf *globalFlags) *cobra.Command {
	var (
		ctxName    string
		endpoint   string
		token      string
		issuer     string
		clientID   string
		scopes     []string
		deviceFlow bool
		listenAddr string
		noBrowser  bool
		caFile     string
		oidcCAFile string
		pqcOnly    bool
		h2c        bool
	)
	cmd := &cobra.Command{
		Use:   "login",
		Short: "Authenticate via OIDC (PKCE or Device Flow) or bearer token and save CLI context",
		RunE: func(cmd *cobra.Command, args []string) error {
			if endpoint == "" {
				return fmt.Errorf("--endpoint is required")
			}
			if ctxName == "" {
				ctxName = "default"
			}

			var refreshToken string
			if token == "" && issuer != "" {
				if clientID == "" {
					return fmt.Errorf("--client-id is required when --issuer is set")
				}
				hc, err := newOIDCHTTPClient(oidcCAFile, pqcOnly)
				if err != nil {
					return err
				}
				tokResp, err := PerformOIDCLogin(cmd.Context(), OIDCLoginOptions{
					Issuer:     issuer,
					ClientID:   clientID,
					Scopes:     scopes,
					DeviceFlow: deviceFlow,
					ListenAddr: listenAddr,
					NoBrowser:  noBrowser,
					HTTPClient: hc,
					Out:        cmd.OutOrStdout(),
				})
				if err != nil {
					return err
				}
				token = tokResp.IDToken
				if token == "" {
					token = tokResp.AccessToken
				}
				if token == "" {
					return errors.New("OIDC token endpoint returned neither id_token nor access_token")
				}
				refreshToken = tokResp.RefreshToken
			}

			cfg, err := loadClientConfig(gf.configPath)
			if err != nil {
				return err
			}
			cfg.CurrentContext = ctxName
			cfg.Contexts[ctxName] = ClientContext{
				Endpoint:     endpoint,
				Token:        token,
				RefreshToken: refreshToken,
				OIDCIssuer:   issuer,
				OIDCClientID: clientID,
				TLSCAFile:    caFile,
				TLSPQCOnly:   pqcOnly,
				H2C:          h2c,
			}
			if err := saveClientConfig(gf.configPath, cfg); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Saved context %q (%s)\n", ctxName, endpoint)
			return nil
		},
	}
	cmd.Flags().StringVar(&ctxName, "name", "default", "Context name")
	cmd.Flags().StringVar(&endpoint, "endpoint", "", "Sigils control-plane URL")
	cmd.Flags().StringVar(&token, "token", "", "Static bearer/OIDC token (skips interactive OIDC flow)")
	cmd.Flags().StringVar(&issuer, "issuer", "", "OIDC issuer URL for PKCE or Device Flow login")
	cmd.Flags().StringVar(&clientID, "client-id", "", "OIDC client ID")
	cmd.Flags().StringSliceVar(&scopes, "scopes", []string{"openid", "profile", "email", "groups"}, "OIDC scopes to request")
	cmd.Flags().BoolVar(&deviceFlow, "device-flow", false, "Use OAuth 2.0 Device Authorization Grant (RFC 8628) instead of browser PKCE")
	cmd.Flags().StringVar(&listenAddr, "listen", "127.0.0.1:0", "Loopback callback listen address for OIDC PKCE flow")
	cmd.Flags().BoolVar(&noBrowser, "no-browser", false, "Print authorization URL instead of opening a browser")
	cmd.Flags().StringVar(&caFile, "ca-file", "", "TLS CA certificate file for Sigils control plane")
	cmd.Flags().StringVar(&oidcCAFile, "oidc-ca-file", "", "Optional TLS CA certificate file for OIDC issuer")
	cmd.Flags().BoolVar(&pqcOnly, "tls-pqc-only", false, "Enforce hybrid/PQC TLS 1.3 key exchange")
	cmd.Flags().BoolVar(&h2c, "h2c", false, "Use plaintext HTTP/2 (h2c)")
	return cmd
}

func newOIDCHTTPClient(caFile string, pqcOnly bool) (*http.Client, error) {
	if caFile == "" && !pqcOnly {
		return &http.Client{Timeout: 30 * time.Second}, nil
	}
	tlsCfg, err := sigilscrypto.NewClientTLSConfig(sigilscrypto.TLSOptions{
		RootCAFile: caFile,
		PQCOnly:    pqcOnly,
	})
	if err != nil {
		return nil, fmt.Errorf("configure OIDC HTTP client TLS: %w", err)
	}
	return &http.Client{
		Transport: &http.Transport{TLSClientConfig: tlsCfg},
		Timeout:   30 * time.Second,
	}, nil
}

// PerformOIDCLogin runs OIDC discovery followed by either Authorization Code Flow with PKCE
// (RFC 7636) or OAuth 2.0 Device Authorization Grant (RFC 8628).
func PerformOIDCLogin(ctx context.Context, opts OIDCLoginOptions) (*oidcTokenResponse, error) {
	if strings.TrimSpace(opts.Issuer) == "" {
		return nil, errors.New("OIDC issuer is required")
	}
	if strings.TrimSpace(opts.ClientID) == "" {
		return nil, errors.New("OIDC client_id is required")
	}
	hc := opts.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	out := opts.Out
	if out == nil {
		out = io.Discard
	}
	scopes := opts.Scopes
	if len(scopes) == 0 {
		scopes = []string{"openid", "profile", "email", "groups"}
	}

	doc, err := discoverOIDC(ctx, hc, opts.Issuer)
	if err != nil {
		return nil, err
	}
	if opts.DeviceFlow {
		return runOIDCDeviceFlow(ctx, hc, doc, opts.ClientID, scopes, out)
	}
	return runOIDCPKCEFlow(ctx, hc, doc, opts, scopes, out)
}

func discoverOIDC(ctx context.Context, hc *http.Client, issuer string) (*oidcDiscoveryDoc, error) {
	discURL := strings.TrimRight(strings.TrimSpace(issuer), "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build OIDC discovery request: %w", err)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("OIDC discovery %s: %w", discURL, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OIDC discovery %s returned HTTP %d", discURL, resp.StatusCode)
	}
	var doc oidcDiscoveryDoc
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return nil, fmt.Errorf("decode OIDC discovery document: %w", err)
	}
	if doc.TokenEndpoint == "" {
		return nil, errors.New("OIDC discovery document missing token_endpoint")
	}
	return &doc, nil
}

func randomBase64URL(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func pkceS256Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func runOIDCPKCEFlow(ctx context.Context, hc *http.Client, doc *oidcDiscoveryDoc, opts OIDCLoginOptions, scopes []string, out io.Writer) (*oidcTokenResponse, error) {
	if doc.AuthorizationEndpoint == "" {
		return nil, errors.New("OIDC discovery document missing authorization_endpoint")
	}
	verifier, err := randomBase64URL(32)
	if err != nil {
		return nil, fmt.Errorf("generate PKCE code_verifier: %w", err)
	}
	state, err := randomBase64URL(24)
	if err != nil {
		return nil, fmt.Errorf("generate OIDC state: %w", err)
	}
	challenge := pkceS256Challenge(verifier)

	listenAddr := opts.ListenAddr
	if listenAddr == "" {
		listenAddr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen OIDC PKCE callback on %s: %w", listenAddr, err)
	}
	defer func() { _ = ln.Close() }()

	redirectURI := "http://" + ln.Addr().String() + "/callback"

	type callbackResult struct {
		code string
		err  error
	}
	resCh := make(chan callbackResult, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if errCode := q.Get("error"); errCode != "" {
			desc := q.Get("error_description")
			http.Error(w, "Authentication failed: "+errCode, http.StatusBadRequest)
			select {
			case resCh <- callbackResult{err: fmt.Errorf("OIDC authorization error %q: %s", errCode, desc)}:
			default:
			}
			return
		}
		gotState := q.Get("state")
		if subtle.ConstantTimeCompare([]byte(gotState), []byte(state)) != 1 {
			http.Error(w, "Invalid state parameter", http.StatusBadRequest)
			select {
			case resCh <- callbackResult{err: errors.New("OIDC callback state mismatch")}:
			default:
			}
			return
		}
		code := q.Get("code")
		if code == "" {
			http.Error(w, "Missing authorization code", http.StatusBadRequest)
			select {
			case resCh <- callbackResult{err: errors.New("OIDC callback missing authorization code")}:
			default:
			}
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "<html><body><h3>Sigils login complete.</h3><p>You may close this tab.</p></body></html>")
		select {
		case resCh <- callbackResult{code: code}:
		default:
		}
	})

	cbSrv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = cbSrv.Serve(ln) }()
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = cbSrv.Shutdown(shutCtx)
	}()

	authURL, err := url.Parse(doc.AuthorizationEndpoint)
	if err != nil {
		return nil, fmt.Errorf("parse authorization_endpoint: %w", err)
	}
	q := authURL.Query()
	q.Set("response_type", "code")
	q.Set("client_id", opts.ClientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", strings.Join(scopes, " "))
	q.Set("state", state)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	authURL.RawQuery = q.Encode()

	_, _ = fmt.Fprintf(out, "Open the following URL in your browser to authenticate:\n%s\n", authURL.String())
	if opts.OnAuthorizeURL != nil {
		opts.OnAuthorizeURL(authURL.String())
	} else if !opts.NoBrowser {
		_ = openBrowser(authURL.String())
	}

	var cb callbackResult
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case cb = <-resCh:
	}
	if cb.err != nil {
		return nil, cb.err
	}

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {opts.ClientID},
		"code":          {cb.code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	}
	return postTokenForm(ctx, hc, doc.TokenEndpoint, form)
}

func runOIDCDeviceFlow(ctx context.Context, hc *http.Client, doc *oidcDiscoveryDoc, clientID string, scopes []string, out io.Writer) (*oidcTokenResponse, error) {
	if doc.DeviceAuthorizationEndpoint == "" {
		return nil, errors.New("OIDC discovery document missing device_authorization_endpoint")
	}
	form := url.Values{
		"client_id": {clientID},
		"scope":     {strings.Join(scopes, " ")},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, doc.DeviceAuthorizationEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("build device auth request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("device authorization request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("device authorization endpoint returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var dev oidcDeviceAuthResponse
	if err := json.NewDecoder(resp.Body).Decode(&dev); err != nil {
		return nil, fmt.Errorf("decode device authorization response: %w", err)
	}
	if dev.DeviceCode == "" {
		return nil, errors.New("device authorization response missing device_code")
	}

	if dev.VerificationURIComplete != "" {
		_, _ = fmt.Fprintf(out, "Visit %s (code: %s) to complete authentication.\n", dev.VerificationURIComplete, dev.UserCode)
	} else {
		_, _ = fmt.Fprintf(out, "Visit %s and enter code: %s\n", dev.VerificationURI, dev.UserCode)
	}

	interval := time.Duration(dev.Interval) * time.Second
	if interval <= 0 {
		interval = 5 * time.Second
	}
	deadline := time.Now().Add(time.Duration(dev.ExpiresIn) * time.Second)
	if dev.ExpiresIn <= 0 {
		deadline = time.Now().Add(10 * time.Minute)
	}

	for {
		if time.Now().After(deadline) {
			return nil, errors.New("OIDC device code expired before authorization completed")
		}
		t := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-t.C:
		}

		pollForm := url.Values{
			"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
			"device_code": {dev.DeviceCode},
			"client_id":   {clientID},
		}
		tok, err := postTokenFormAllowPending(ctx, hc, doc.TokenEndpoint, pollForm)
		if err != nil {
			return nil, err
		}
		switch tok.Error {
		case "":
			return tok, nil
		case "authorization_pending":
			continue
		case "slow_down":
			interval += 5 * time.Second
			continue
		default:
			return nil, fmt.Errorf("OIDC device token error %q: %s", tok.Error, tok.ErrorDescription)
		}
	}
}

func postTokenForm(ctx context.Context, hc *http.Client, tokenEndpoint string, form url.Values) (*oidcTokenResponse, error) {
	tok, err := postTokenFormAllowPending(ctx, hc, tokenEndpoint, form)
	if err != nil {
		return nil, err
	}
	if tok.Error != "" {
		return nil, fmt.Errorf("OIDC token error %q: %s", tok.Error, tok.ErrorDescription)
	}
	return tok, nil
}

func postTokenFormAllowPending(ctx context.Context, hc *http.Client, tokenEndpoint string, form url.Values) (*oidcTokenResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("build token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("token request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	var tok oidcTokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tok); err != nil {
		return nil, fmt.Errorf("decode token response (HTTP %d): %w", resp.StatusCode, err)
	}
	if resp.StatusCode >= 500 {
		return nil, fmt.Errorf("OIDC token endpoint returned HTTP %d: %s", resp.StatusCode, tok.Error)
	}
	return &tok, nil
}

func openBrowser(targetURL string) error {
	var name string
	var args []string
	switch runtime.GOOS {
	case "darwin":
		name = "open"
		args = []string{targetURL}
	case "windows":
		name = "rundll32"
		args = []string{"url.dll,FileProtocolHandler", targetURL}
	default:
		name = "xdg-open"
		args = []string{targetURL}
	}
	return exec.Command(name, args...).Start()
}
