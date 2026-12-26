package tangrath

import (
	"bufio"
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
)

var issuer string

// The same mock server is used by the tests of every language. It needs Node 24.
func TestMain(m *testing.M) {
	cmd := exec.Command("node", "../src/mock.ts", "0")
	cmd.Stderr = os.Stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		panic(err)
	}
	if err := cmd.Start(); err != nil {
		panic(err)
	}
	line, err := bufio.NewReader(out).ReadString('\n')
	url, ok := strings.CutPrefix(strings.TrimSpace(line), "Mock Tang Rath: ")
	if err != nil || !ok {
		panic("mock server did not start: " + line)
	}
	issuer = url
	code := m.Run()
	_ = cmd.Process.Kill()
	os.Exit(code)
}

func client(t *testing.T, change func(*Config)) *Client {
	t.Helper()
	cfg := Config{ClientID: "demo", ClientSecret: "demo", RedirectURI: "http://localhost:3000/callback", Issuer: issuer}
	if change != nil {
		change(&cfg)
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func visit(t *testing.T, to, person string) url.Values {
	t.Helper()
	hc := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := hc.Get(to + "&mock_person=" + person)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	back, err := res.Location()
	if err != nil {
		t.Fatal(err)
	}
	return back.Query()
}

func enter(t *testing.T, person string, change func(*Config)) (*User, error) {
	t.Helper()
	c := client(t, change)
	to, s := c.Login()
	u, _, err := c.Callback(context.Background(), visit(t, to, person), s)
	return u, err
}

func refused(t *testing.T, err, want error, text string) {
	t.Helper()
	if !errors.Is(err, want) || !strings.Contains(err.Error(), text) {
		t.Errorf("want %v (%s), got %v", want, text, err)
	}
}

func TestLogin(t *testing.T) {
	for _, id := range []string{"demo", "text-values"} {
		u, err := enter(t, "0", func(c *Config) { c.ClientID = id })
		if err != nil {
			t.Fatal(err)
		}
		if u.Sub != "mock-0" || u.CitizenID != "0000000000019" || !u.CitizenIDVerified || u.Name != "สมชาย ทดสอบ" || u.IAL != 2.3 || u.Email != "" {
			t.Fatalf("unexpected user %+v", u)
		}
	}
	c := client(t, nil)
	to, s := c.Login()
	back := visit(t, to, "0")
	_, tok, err := c.Callback(context.Background(), back, s)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(c.LogoutURL(tok.IDToken, "http://localhost:3000/"), issuer+"/connect/endsession?id_token_hint=ey") {
		t.Error("logout")
	}
	_, _, err = c.Callback(context.Background(), back, s)
	refused(t, err, ErrHTTP, "invalid_grant")
	guess := s
	guess.Verifier = "guess"
	_, _, err = c.Callback(context.Background(), visit(t, to, "0"), guess)
	refused(t, err, ErrHTTP, "invalid_grant")
}

func TestUnproven(t *testing.T) {
	_, err := enter(t, "2", nil)
	refused(t, err, ErrIAL, "1.1")
	_, err = enter(t, "1", func(c *Config) { c.MinIAL = 2.3 })
	refused(t, err, ErrIAL, "1.3")
	_, err = enter(t, "0", func(c *Config) { c.Scopes = []string{"citizen_id"} })
	refused(t, err, ErrIAL, "missing")
	_, err = enter(t, "0", func(c *Config) { c.Scopes = []string{"citizen_id", "ial_level"} })
	refused(t, err, ErrIAL, "verified")
	if u, err := enter(t, "2", func(c *Config) { c.AllowUnproven = true }); err != nil || u.CitizenIDVerified {
		t.Error(u, err)
	}
}

func TestRefusals(t *testing.T) {
	for id, want := range map[string]string{
		"bad-signature": "signature is not valid", "bad-alg": "RS256", "bad-kid": "unknown key", "bad-issuer": "issuer", "bad-audience": "audience", "extra-audience": "audience",
		"bad-nonce": "nonce", "no-nonce": "nonce", "expired": "expiry", "future": "issue time", "no-id-token": "did not return", "other-userinfo": "someone else",
	} {
		_, err := enter(t, "0", func(c *Config) { c.ClientID = id })
		refused(t, err, ErrToken, want)
	}
	_, err := enter(t, "0", func(c *Config) { c.ClientID = "not-json" })
	refused(t, err, ErrHTTP, "JSON")
	_, err = enter(t, "0", func(c *Config) { c.ClientSecret = "wrong" })
	refused(t, err, ErrHTTP, "invalid_client")
	_, err = enter(t, "0", func(c *Config) { c.RawSecret = true })
	refused(t, err, ErrHTTP, "invalid_client")
	_, err = enter(t, "deny", nil)
	refused(t, err, ErrDenied, "access_denied")

	c := client(t, nil)
	to, _ := c.Login()
	_, theirs := c.Login()
	back := visit(t, to, "0")
	for _, s := range []Session{theirs, {}} {
		_, _, err := c.Callback(context.Background(), back, s)
		refused(t, err, ErrState, "")
	}
	_, _, err = c.Callback(context.Background(), url.Values{}, Session{})
	refused(t, err, ErrState, "")
}

func TestHelpers(t *testing.T) {
	if EncodeSecret(" demo\n") != "399e80a07bd12a4020a68c710f02ef55" {
		t.Error("secret")
	}
	if _, err := New(Config{ClientID: "a", ClientSecret: "b", RedirectURI: "c", Issuer: "http://example.com"}); err == nil {
		t.Error("plain http issuer accepted")
	}
	if MaskCitizenID("0000000000019") != "x-xxxx-xxxxx-01-9" || strings.Contains(MaskCitizenID("12"), "2") {
		t.Error("mask")
	}
}
