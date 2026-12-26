// Package tangrath adds "log in with Tang Rath" (ทางรัฐ, DGA Digital ID) to a Go server.
// It uses only the standard library.
package tangrath

import (
	"context"
	"crypto"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	Production = "https://connect.egov.go.th"
	UAT        = "https://connect.dga.or.th"
)

// Compare with errors.Is.
var (
	ErrDenied = errors.New("tangrath: user cancelled or request refused")
	ErrState  = errors.New("tangrath: callback does not belong to this login")
	ErrToken  = errors.New("tangrath: ID token failed verification")
	ErrIAL    = errors.New("tangrath: identity is not proven well enough")
	ErrHTTP   = errors.New("tangrath: request to DGA failed")
)

// DefaultScopes is used when Config.Scopes is empty.
var DefaultScopes = []string{"openid", "citizen_id", "citizen_id_verified", "given_name", "family_name", "ial_level"}

type Config struct {
	// ClientID is the Consumer-Key from DGA.
	ClientID string
	// ClientSecret is the ConsumerSecret, exactly as DGA sent it. It is converted for you.
	ClientSecret string
	// RedirectURI must match the one registered with DGA character for character.
	RedirectURI string
	// Scopes is DefaultScopes when empty. "openid" is always added.
	Scopes []string
	// Issuer is Production when empty. Use UAT or the mock server for testing.
	Issuer string
	// MinIAL is 1.3 when zero. People can open an account without proving who they are. Anyone below this level is refused,
	// and so is a citizen ID that is not marked as verified.
	MinIAL float64
	// AllowUnproven turns the MinIAL check off.
	AllowUnproven bool
	// RawSecret is for when DGA tells you to send the secret without converting it.
	RawSecret bool
	// HTTPClient defaults to one with a 15 second timeout.
	HTTPClient *http.Client
}

// Session must be kept for this visitor between Login and Callback.
type Session struct {
	State    string `json:"state"`
	Nonce    string `json:"nonce"`
	Verifier string `json:"verifier"`
}

// User holds what DGA said about the person. Text you have no scope for is empty.
type User struct {
	Sub                 string
	CitizenID           string
	CitizenIDVerified   bool
	GivenName           string
	FamilyName          string
	Name                string
	Email               string
	EmailVerified       bool
	PhoneNumber         string
	PhoneNumberVerified bool
	// IAL is the identity assurance level, such as 1.3 or 2.3. It is 0 when DGA did not say.
	IAL float64
	// Claims has everything, as DGA sent it.
	Claims map[string]any
}

type Tokens struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	// IDToken is needed for LogoutURL.
	IDToken string `json:"id_token"`
}

type Client struct {
	cfg     Config
	mu      sync.Mutex
	keys    map[string]*rsa.PublicKey
	fetched time.Time
}

func New(cfg Config) (*Client, error) {
	if cfg.ClientID == "" || cfg.ClientSecret == "" || cfg.RedirectURI == "" {
		return nil, errors.New("tangrath: ClientID, ClientSecret and RedirectURI are required")
	}
	if cfg.Issuer == "" {
		cfg.Issuer = Production
	}
	if cfg.MinIAL == 0 {
		cfg.MinIAL = 1.3
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = DefaultScopes
	}
	cfg.Issuer = strings.TrimSuffix(cfg.Issuer, "/")
	u, err := url.Parse(cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("tangrath: issuer: %w", err)
	}
	if u.Scheme != "https" && u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1" {
		return nil, errors.New("tangrath: issuer must use https")
	}
	hc := http.Client{Timeout: 15 * time.Second}
	if cfg.HTTPClient != nil {
		hc = *cfg.HTTPClient
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	cfg.HTTPClient = &hc
	return &Client{cfg: cfg}, nil
}

// Login returns the URL to redirect the visitor to, and the session to keep until the callback.
func (c *Client) Login() (string, Session) {
	s := Session{State: random(), Nonce: random(), Verifier: random()}
	scopes := []string{"openid"}
	for _, x := range c.cfg.Scopes {
		if !slices.Contains(scopes, x) {
			scopes = append(scopes, x)
		}
	}
	sum := sha256.Sum256([]byte(s.Verifier))
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {c.cfg.ClientID},
		"redirect_uri":          {c.cfg.RedirectURI},
		"scope":                 {strings.Join(scopes, " ")},
		"state":                 {s.State},
		"nonce":                 {s.Nonce},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"},
	}
	return c.cfg.Issuer + "/connect/authorize?" + q.Encode(), s
}

// Callback finishes the login. Pass r.URL.Query() and the session from Login.
func (c *Client) Callback(ctx context.Context, q url.Values, s Session) (*User, *Tokens, error) {
	if s.State == "" || s.Nonce == "" || s.Verifier == "" || q.Get("state") != s.State {
		return nil, nil, ErrState
	}
	if e := q.Get("error"); e != "" {
		return nil, nil, fmt.Errorf("%w: %s %s", ErrDenied, e, q.Get("error_description"))
	}
	if q.Get("code") == "" {
		return nil, nil, fmt.Errorf("%w: no code", ErrState)
	}
	secret := c.cfg.ClientSecret
	if !c.cfg.RawSecret {
		secret = EncodeSecret(secret)
	}
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {q.Get("code")}, "redirect_uri": {c.cfg.RedirectURI},
		"code_verifier": {s.Verifier}, "client_id": {c.cfg.ClientID}, "client_secret": {secret},
	}
	var t Tokens
	if err := c.request(ctx, http.MethodPost, "/connect/token", form, "", &t); err != nil {
		return nil, nil, err
	}
	if t.AccessToken == "" {
		return nil, nil, fmt.Errorf("%w: no access token in the answer", ErrHTTP)
	}
	if t.IDToken == "" {
		return nil, nil, fmt.Errorf("%w: DGA did not return one", ErrToken)
	}
	signed, err := c.verify(ctx, t.IDToken, s.Nonce)
	if err != nil {
		return nil, nil, err
	}

	// The ID token says who logged in. The personal data is at the userinfo endpoint.
	var info map[string]any
	if err := c.request(ctx, http.MethodGet, "/connect/userinfo", nil, t.AccessToken, &info); err != nil {
		return nil, nil, err
	}
	if info["sub"] != signed["sub"] {
		return nil, nil, fmt.Errorf("%w: userinfo is about someone else", ErrToken)
	}
	maps.Copy(info, signed) // what is signed wins
	u := userFrom(info)
	if !c.cfg.AllowUnproven {
		if u.IAL < c.cfg.MinIAL {
			return nil, nil, fmt.Errorf("%w: level is %v (0 = missing), at least %v is needed", ErrIAL, u.IAL, c.cfg.MinIAL)
		}
		if u.CitizenID != "" && !u.CitizenIDVerified {
			return nil, nil, fmt.Errorf("%w: citizen ID is not marked as verified (is the citizen_id_verified scope there?)", ErrIAL)
		}
	}
	return u, &t, nil
}

// LogoutURL is where to redirect after you have ended your own session. Without this the next person on the same computer
// can get in without scanning. returnTo may be empty, and must be registered with DGA if it is not.
func (c *Client) LogoutURL(idToken, returnTo string) string {
	q := url.Values{"id_token_hint": {idToken}}
	if returnTo != "" {
		q.Set("post_logout_redirect_uri", returnTo)
	}
	return c.cfg.Issuer + "/connect/endsession?" + q.Encode()
}

func (c *Client) verify(ctx context.Context, idToken, nonce string) (map[string]any, error) {
	bad := func(why string) (map[string]any, error) { return nil, fmt.Errorf("%w: %s", ErrToken, why) }

	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return bad("malformed")
	}
	var header struct{ Alg, Kid string }
	if decode(parts[0], &header) != nil {
		return bad("malformed header")
	}
	if header.Alg != "RS256" {
		return bad("not signed with RS256")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return bad("malformed signature")
	}
	key, err := c.key(ctx, header.Kid)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], sig) != nil {
		return bad("signature is not valid")
	}

	var std struct {
		Iss, Sub, Nonce string
		Aud             audience
		Exp, Iat        float64
	}
	var claims map[string]any
	if decode(parts[1], &std) != nil || decode(parts[1], &claims) != nil {
		return bad("malformed claims")
	}
	now := float64(time.Now().Unix())
	const skew = 60
	switch {
	case std.Iss != c.cfg.Issuer:
		return bad("wrong issuer")
	case len(std.Aud) == 0 || slices.ContainsFunc(std.Aud, func(a string) bool { return a != c.cfg.ClientID }):
		return bad("wrong audience")
	case std.Exp < now-skew:
		return bad("wrong expiry")
	case std.Iat == 0 || std.Iat > now+skew:
		return bad("wrong issue time")
	case std.Nonce != nonce:
		return bad("wrong nonce")
	case std.Sub == "":
		return bad("no subject")
	}
	return claims, nil
}

func (c *Client) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	c.mu.Lock()
	keys, age := c.keys, time.Since(c.fetched)
	c.mu.Unlock() // never held during a request, so a slow answer does not block other logins

	// Hourly, so that a key DGA withdraws stops being trusted. Unknown key IDs
	// also trigger a refresh, at most once a minute.
	if age > time.Hour || (keys[kid] == nil && age > time.Minute) {
		var set struct {
			Keys []struct{ Kid, Kty, N, E string }
		}
		if err := c.request(ctx, http.MethodGet, "/.well-known/openid-configuration/jwks", nil, "", &set); err != nil {
			return nil, err
		}
		keys = map[string]*rsa.PublicKey{}
		for _, k := range set.Keys {
			n, errN := base64.RawURLEncoding.DecodeString(k.N)
			e, errE := base64.RawURLEncoding.DecodeString(k.E)
			if k.Kty != "RSA" || errN != nil || errE != nil || len(n) < 256 || len(e) > 4 {
				continue
			}
			keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		}
		c.mu.Lock()
		c.keys, c.fetched = keys, time.Now()
		c.mu.Unlock()
	}
	if k := keys[kid]; k != nil {
		return k, nil
	}
	return nil, fmt.Errorf("%w: signed with an unknown key", ErrToken)
}

func (c *Client) request(ctx context.Context, method, path string, form url.Values, bearer string, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, c.cfg.Issuer+path, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := c.cfg.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrHTTP, err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("%w: %w", ErrHTTP, err)
	}
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: status %d %.300s", ErrHTTP, res.StatusCode, body)
	}
	if json.Unmarshal(body, out) != nil {
		return fmt.Errorf("%w: answer is not the expected JSON", ErrHTTP)
	}
	return nil
}

// EncodeSecret does what DGA's own PHP and .NET samples do before they send the secret: MD5 with the salt "EGA", seven times.
// It is their format, not a way to protect anything. Use this when you log in with another OpenID Connect library.
func EncodeSecret(secret string) string {
	s := strings.TrimSpace(secret)
	for range 7 {
		sum := md5.Sum([]byte(s + "EGA"))
		s = hex.EncodeToString(sum[:])
	}
	return s
}

// MaskCitizenID hides all but the last three digits, for logs and screens.
func MaskCitizenID(id string) string {
	if len(id) != 13 || strings.Trim(id, "0123456789") != "" {
		return "x-xxxx-xxxxx-xx-x"
	}
	return "x-xxxx-xxxxx-" + id[10:12] + "-" + id[12:]
}

func userFrom(c map[string]any) *User {
	text := func(k string) string {
		switch v := c[k].(type) {
		case string:
			return v
		case float64:
			return strconv.FormatFloat(v, 'f', -1, 64)
		}
		return ""
	}
	yes := func(k string) bool { return c[k] == true || strings.EqualFold(text(k), "true") } // sent as text by some versions
	u := &User{
		Sub: text("sub"), CitizenID: text("citizen_id"), CitizenIDVerified: yes("citizen_id_verified"),
		GivenName: text("given_name"), FamilyName: text("family_name"), Name: text("name"),
		Email: text("email"), EmailVerified: yes("email_verified"), PhoneNumber: text("phone_number"), PhoneNumberVerified: yes("phone_number_verified"),
		Claims: c,
	}
	if u.Name == "" {
		u.Name = strings.TrimSpace(u.GivenName + " " + u.FamilyName)
	}
	if ial, err := strconv.ParseFloat(text("ial_level"), 64); err == nil && ial > 0 && ial < 10 { // not NaN, not Inf
		u.IAL = ial
	}
	return u
}

type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		*a = audience{one}
		return nil
	}
	return json.Unmarshal(b, (*[]string)(a))
}

func decode(part string, out any) error {
	b, err := base64.RawURLEncoding.DecodeString(part)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

func random() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
