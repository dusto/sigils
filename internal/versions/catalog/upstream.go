package catalog

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/versions"
)

// Upstream sources (low-cardinality "source" metric label).
const (
	SourceImageFactory    = "image_factory"
	SourceGitHub          = "github"
	SourceKubeletRegistry = "kubelet_registry"
	SourceDLK8s           = "dl_k8s_io"
	SourceMirror          = "mirror"
)

// Error reasons (low-cardinality "reason" metric label).
const (
	ErrReasonHTTPStatus = "http_status"
	ErrReasonTimeout    = "timeout"
	ErrReasonTLS        = "tls"
	ErrReasonNetwork    = "network"
	ErrReasonParse      = "parse"
	ErrReasonStore      = "store"
)

// Default upstream endpoints.
const (
	DefaultImageFactoryURL    = "https://factory.talos.dev"
	DefaultGitHubAPIURL       = "https://api.github.com"
	DefaultKubeletRegistryURL = "https://ghcr.io"
	DefaultDLK8sURL           = "https://dl.k8s.io"
)

// maxUpstreamBody bounds every upstream response body.
const maxUpstreamBody = 8 << 20

// syncError carries the metric reason for a failed upstream or store step.
type syncError struct {
	reason string
	err    error
}

func (e *syncError) Error() string { return e.err.Error() }
func (e *syncError) Unwrap() error { return e.err }

func errReason(err error) string {
	var se *syncError
	if errors.As(err, &se) {
		return se.reason
	}
	return ErrReasonNetwork
}

func parseErr(format string, args ...any) error {
	return &syncError{reason: ErrReasonParse, err: fmt.Errorf(format, args...)}
}

func storeErr(err error) error { return &syncError{reason: ErrReasonStore, err: err} }

func classifyTransportErr(err error) error {
	reason := ErrReasonNetwork
	var netErr net.Error
	var certErr *tls.CertificateVerificationError
	var unknownAuth x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var recordErr tls.RecordHeaderError
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		reason = ErrReasonTimeout
	case errors.As(err, &certErr), errors.As(err, &unknownAuth), errors.As(err, &hostErr),
		errors.As(err, &recordErr), strings.Contains(err.Error(), "tls:"):
		reason = ErrReasonTLS
	}
	return &syncError{reason: reason, err: err}
}

// discovered is one release seen upstream.
type discovered struct {
	version    string
	releasedAt *time.Time
}

type fetcher struct {
	client  *http.Client
	timeout time.Duration
	metrics *Metrics
}

// get performs one GET, records sigils_version_sync_upstream_http_requests_total, and returns the
// (bounded) body for 2xx responses. notFoundOK turns a 404 into (nil, false, nil).
func (f *fetcher) get(ctx context.Context, source, rawURL string, header http.Header, notFoundOK bool) ([]byte, http.Header, error) {
	shown := RedactURL(rawURL)
	reqCtx, cancel := context.WithTimeout(ctx, f.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, nil, parseErr("build request for %s: %w", shown, redactURLError(err))
	}
	for k, vs := range header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	req.Header.Set("User-Agent", "sigils-version-sync")
	resp, err := f.client.Do(req)
	if err != nil {
		f.metrics.observeHTTP(source, "error")
		return nil, nil, classifyTransportErr(fmt.Errorf("GET %s: %w", shown, redactURLError(err)))
	}
	defer func() { _ = resp.Body.Close() }()
	f.metrics.observeHTTP(source, strconv.Itoa(resp.StatusCode))
	if notFoundOK && resp.StatusCode == http.StatusNotFound {
		return nil, resp.Header, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return nil, resp.Header, &syncError{reason: ErrReasonHTTPStatus, err: fmt.Errorf("GET %s: HTTP %d", shown, resp.StatusCode)}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamBody+1))
	if err != nil {
		return nil, resp.Header, classifyTransportErr(fmt.Errorf("read %s: %w", shown, redactURLError(err)))
	}
	if len(body) > maxUpstreamBody {
		return nil, resp.Header, parseErr("GET %s: response exceeds %d bytes", shown, maxUpstreamBody)
	}
	return body, resp.Header, nil
}

func (f *fetcher) getJSON(ctx context.Context, source, rawURL string, header http.Header, out any) (http.Header, error) {
	body, h, err := f.get(ctx, source, rawURL, header, false)
	if err != nil {
		return h, err
	}
	if err := json.Unmarshal(body, out); err != nil {
		return h, parseErr("decode %s: %w", RedactURL(rawURL), err)
	}
	return h, nil
}

// RedactURL drops userinfo, the query, and the fragment from rawURL. Configured URLs may carry
// credentials or signed query parameters; only the redacted form may reach API responses,
// logs, metrics, or stored sync errors.
func RedactURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "<unparseable URL>"
	}
	hadQuery := u.RawQuery != "" || u.ForceQuery
	u.User, u.RawQuery, u.ForceQuery, u.Fragment, u.RawFragment = nil, "", false, "", ""
	if hadQuery {
		return u.String() + "?<redacted>"
	}
	return u.String()
}

// redactURLError rewrites the URL inside net/http and net/url errors, which otherwise repeat
// the full request or redirect URL.
func redactURLError(err error) error {
	if ue, ok := errors.AsType[*url.Error](err); ok {
		ue.URL = RedactURL(ue.URL)
	}
	return err
}

func joinURL(base string, elems ...string) string {
	u, err := url.JoinPath(base, elems...)
	if err != nil {
		return strings.TrimRight(base, "/") + "/" + strings.Join(elems, "/")
	}
	return u
}

// --- Talos sources ---

func (f *fetcher) imageFactoryTalos(ctx context.Context, base string) ([]discovered, error) {
	var tags []string
	if _, err := f.getJSON(ctx, SourceImageFactory, joinURL(base, "versions"), nil, &tags); err != nil {
		return nil, err
	}
	out := make([]discovered, 0, len(tags))
	for _, t := range tags {
		out = append(out, discovered{version: t})
	}
	return out, nil
}

type githubRelease struct {
	TagName     string     `json:"tag_name"`
	PublishedAt *time.Time `json:"published_at"`
	Draft       bool       `json:"draft"`
	Prerelease  bool       `json:"prerelease"`
}

func (f *fetcher) githubTalos(ctx context.Context, base string) ([]discovered, error) {
	var rels []githubRelease
	h := http.Header{"Accept": {"application/vnd.github+json"}}
	if _, err := f.getJSON(ctx, SourceGitHub, joinURL(base, "repos", "siderolabs", "talos", "releases")+"?per_page=100", h, &rels); err != nil {
		return nil, err
	}
	out := make([]discovered, 0, len(rels))
	for _, r := range rels {
		if r.Draft || r.Prerelease {
			continue
		}
		out = append(out, discovered{version: r.TagName, releasedAt: r.PublishedAt})
	}
	return out, nil
}

type factoryArtifact struct {
	Name        string `json:"name"`
	Ref         string `json:"ref"`
	Image       string `json:"image"`
	Digest      string `json:"digest"`
	Description string `json:"description"`
}

func toArtifacts(kind string, in []factoryArtifact) []store.ReleaseArtifact {
	out := make([]store.ReleaseArtifact, 0, len(in))
	for _, a := range in {
		if a.Name == "" {
			continue
		}
		ref := a.Ref
		if ref == "" {
			ref = a.Image
		}
		out = append(out, store.ReleaseArtifact{Kind: kind, Name: a.Name, Ref: ref, Digest: a.Digest, Description: a.Description})
	}
	return out
}

func (f *fetcher) imageFactoryArtifacts(ctx context.Context, base, version string) ([]store.ReleaseArtifact, error) {
	var exts, overlays []factoryArtifact
	if _, err := f.getJSON(ctx, SourceImageFactory, joinURL(base, "version", version, "extensions", "official"), nil, &exts); err != nil {
		return nil, err
	}
	if _, err := f.getJSON(ctx, SourceImageFactory, joinURL(base, "version", version, "overlays", "official"), nil, &overlays); err != nil {
		return nil, err
	}
	return append(toArtifacts(store.ArtifactKindExtension, exts), toArtifacts(store.ArtifactKindOverlay, overlays)...), nil
}

// --- Kubernetes sources ---

var linkNextRe = regexp.MustCompile(`<([^>]+)>\s*;\s*rel="?next"?`)

const maxRegistryPages = 20

func (f *fetcher) kubeletRegistryK8s(ctx context.Context, base string) ([]discovered, error) {
	var tok struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	tokenURL := joinURL(base, "token") + "?service=ghcr.io&scope=" + url.QueryEscape("repository:siderolabs/kubelet:pull")
	if _, err := f.getJSON(ctx, SourceKubeletRegistry, tokenURL, nil, &tok); err != nil {
		return nil, err
	}
	bearer := tok.Token
	if bearer == "" {
		bearer = tok.AccessToken
	}
	h := http.Header{}
	if bearer != "" {
		h.Set("Authorization", "Bearer "+bearer)
	}
	baseURL, err := url.Parse(base)
	if err != nil {
		return nil, parseErr("parse registry URL: %w", err)
	}
	next := joinURL(base, "v2", "siderolabs", "kubelet", "tags", "list") + "?n=1000"
	var out []discovered
	for page := 0; next != "" && page < maxRegistryPages; page++ {
		var list struct {
			Tags []string `json:"tags"`
		}
		respHeader, err := f.getJSON(ctx, SourceKubeletRegistry, next, h, &list)
		if err != nil {
			return nil, err
		}
		for _, t := range list.Tags {
			out = append(out, discovered{version: t})
		}
		m := linkNextRe.FindStringSubmatch(respHeader.Get("Link"))
		if m == nil {
			break
		}
		ref, err := url.Parse(m[1])
		if err != nil {
			return nil, parseErr("parse registry Link header: %w", err)
		}
		pageURL, err := url.Parse(next)
		if err != nil {
			return nil, parseErr("parse registry page URL: %w", err)
		}
		link := pageURL.ResolveReference(ref)
		if !sameOrigin(baseURL, link) {
			return nil, parseErr("registry pagination link changed origin")
		}
		next = link.String()
	}
	return out, nil
}

func (f *fetcher) dlK8s(ctx context.Context, base string, minors []versions.Minor) ([]discovered, error) {
	var out []discovered
	for _, m := range minors {
		body, _, err := f.get(ctx, SourceDLK8s, joinURL(base, "release", fmt.Sprintf("stable-%d.%d.txt", m.Major, m.Minor)), nil, true)
		if err != nil {
			return nil, err
		}
		if body == nil {
			continue // minor not released yet
		}
		v := strings.TrimSpace(string(body))
		if _, err := versions.Parse(v); err != nil {
			return nil, parseErr("dl.k8s.io stable-%d.%d.txt: %w", m.Major, m.Minor, err)
		}
		out = append(out, discovered{version: v})
	}
	return out, nil
}

// --- Mirror ---

type mirrorRelease struct {
	Version    string     `json:"version"`
	ReleasedAt *time.Time `json:"released_at,omitempty"`
}

type mirrorArtifacts struct {
	Extensions []factoryArtifact `json:"extensions"`
	Overlays   []factoryArtifact `json:"overlays"`
}

// MirrorDocument is the single JSON document served by versions.mirror_url for air-gapped
// installs; it replaces every other upstream source.
type MirrorDocument struct {
	Talos          []mirrorRelease            `json:"talos"`
	Kubernetes     []mirrorRelease            `json:"kubernetes"`
	TalosArtifacts map[string]mirrorArtifacts `json:"talos_artifacts,omitempty"`
}

func (f *fetcher) mirror(ctx context.Context, rawURL string) (*MirrorDocument, error) {
	var doc MirrorDocument
	if _, err := f.getJSON(ctx, SourceMirror, rawURL, nil, &doc); err != nil {
		return nil, err
	}
	if len(doc.Talos) == 0 && len(doc.Kubernetes) == 0 {
		return nil, parseErr("mirror document %s lists no releases", RedactURL(rawURL))
	}
	return &doc, nil
}

func fromMirror(in []mirrorRelease) []discovered {
	out := make([]discovered, 0, len(in))
	for _, r := range in {
		out = append(out, discovered{version: r.Version, releasedAt: r.ReleasedAt})
	}
	return out
}

// NewSyncHTTPClient builds the outbound client for version sync: TLS 1.3 minimum with hybrid PQC
// key exchange preferred (or required when pqcOnly) per S-0002 R1. caFile, when set, replaces the
// system roots (for a private mirror).
func NewSyncHTTPClient(pqcOnly bool, caFile string) (*http.Client, error) {
	tlsCfg, err := sigilscrypto.NewClientTLSConfig(sigilscrypto.TLSOptions{PQCOnly: pqcOnly, RootCAFile: caFile})
	if err != nil {
		return nil, fmt.Errorf("version sync TLS config: %w", err)
	}
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, errors.New("unexpected default HTTP transport type")
	}
	tr := base.Clone()
	tr.TLSClientConfig = tlsCfg
	tr.ForceAttemptHTTP2 = true
	return &http.Client{Transport: tr, CheckRedirect: checkSyncRedirect}, nil
}

func sameOrigin(a, b *url.URL) bool {
	return a.Scheme == b.Scheme && strings.EqualFold(a.Host, b.Host) && b.User == nil
}

func checkSyncRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	first := via[0]
	// Public release downloads can redirect to HTTPS CDNs. Keep registry
	// credentials and the bootstrap plaintext exception on the original origin.
	if !sameOrigin(first.URL, req.URL) && (req.URL.Scheme != "https" || first.Header.Get("Authorization") != "") {
		return errors.New("version sync redirect violates transport or origin policy")
	}
	return nil
}
