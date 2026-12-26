package io.github.nuttakulsv.tangrath;

import static org.junit.jupiter.api.Assertions.*;

import io.github.nuttakulsv.tangrath.TangRathException.Code;
import java.net.URI;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/** Runs against the same mock server as the tests of the other languages. It needs Node 24. */
class TangRathTest {
    static Process mock;
    static String issuer;

    @BeforeAll
    static void start() throws Exception {
        mock = new ProcessBuilder("node", "../src/mock.ts", "0").redirectError(ProcessBuilder.Redirect.INHERIT).start();
        issuer = mock.inputReader(StandardCharsets.UTF_8).readLine().replace("Mock Tang Rath: ", "").trim();
    }

    @AfterAll
    static void stop() {
        mock.destroy();
    }

    static TangRath client(String id, String secret) {
        return new TangRath(new TangRath.Config(id, secret, "http://localhost:3000/callback", issuer));
    }

    static TangRath client(List<String> scopes, double minIal, boolean raw) {
        return new TangRath(new TangRath.Config("demo", "demo", "http://localhost:3000/callback", scopes, issuer, minIal, raw));
    }

    static Map<String, String> visit(String url, String person) throws Exception {
        var res = HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create(url + "&mock_person=" + person)).build(), HttpResponse.BodyHandlers.discarding());
        var q = new HashMap<String, String>();
        for (String pair : URI.create(res.headers().firstValue("location").orElseThrow()).getRawQuery().split("&")) {
            var kv = pair.split("=", 2);
            q.put(kv[0], URLDecoder.decode(kv[1], StandardCharsets.UTF_8));
        }
        return q;
    }

    static TangRath.Result finish(TangRath t, Map<String, String> q, TangRath.Session s) {
        return t.callback(q.get("code"), q.get("state"), q.get("error"), s);
    }

    static TangRath.Result enter(TangRath t, String person) throws Exception {
        var login = t.login();
        return finish(t, visit(login.url(), person), login.session());
    }

    static void refused(Code code, String text, Executable run) {
        var e = assertThrows(TangRathException.class, run);
        assertEquals(code, e.code(), e.getMessage());
        assertTrue(e.getMessage().contains(text), e.getMessage());
    }

    @ParameterizedTest
    @ValueSource(strings = {"demo", "text-values"})
    void login(String id) throws Exception {
        var t = client(id, "demo");
        var login = t.login();
        var back = visit(login.url(), "0");
        var r = finish(t, back, login.session());
        assertEquals("0000000000019", r.user().citizenId());
        assertTrue(r.user().citizenIdVerified());
        assertEquals("สมชาย ทดสอบ", r.user().name());
        assertEquals(2.3, r.user().ial());
        assertEquals("", r.user().get("email"));
        assertTrue(t.logoutUrl(r.tokens().idToken(), "http://localhost:3000/").startsWith(issuer + "/connect/endsession?id_token_hint=ey"));

        refused(Code.HTTP, "invalid_grant", () -> finish(t, back, login.session()));
        var guess = new TangRath.Session(login.session().state(), login.session().nonce(), "guess");
        var other = visit(login.url(), "0");
        refused(Code.HTTP, "invalid_grant", () -> finish(t, other, guess));
    }

    @Test
    void unproven() throws Exception {
        refused(Code.IAL, "1.1", () -> enter(client("demo", "demo"), "2"));
        refused(Code.IAL, "1.3", () -> enter(client(TangRath.DEFAULT_SCOPES, 2.3, false), "1"));
        refused(Code.IAL, "missing", () -> enter(client(List.of("citizen_id"), 1.3, false), "0"));
        refused(Code.IAL, "verified", () -> enter(client(List.of("citizen_id", "ial_level"), 1.3, false), "0"));
        assertFalse(enter(client(TangRath.DEFAULT_SCOPES, 0, false), "2").user().citizenIdVerified());
    }

    @ParameterizedTest
    @CsvSource({
        "bad-signature,signature", "bad-alg,RS256", "bad-kid,unknown key", "bad-issuer,issuer", "bad-audience,audience", "extra-audience,audience",
        "bad-nonce,nonce", "no-nonce,nonce", "expired,expiry", "future,issue time", "no-id-token,did not return", "other-userinfo,someone else"
    })
    void refusesBadTokens(String id, String why) {
        refused(Code.TOKEN, why, () -> enter(client(id, "demo"), "0"));
    }

    @Test
    void refusesTheRest() throws Exception {
        var t = client("demo", "demo");
        var login = t.login();
        var back = visit(login.url(), "0");
        refused(Code.STATE, "session", () -> finish(t, back, t.login().session()));
        refused(Code.STATE, "session", () -> finish(t, back, null));
        refused(Code.STATE, "session", () -> t.callback("x", null, null, new TangRath.Session(null, null, null)));
        refused(Code.DENIED, "access_denied", () -> enter(t, "deny"));
        refused(Code.HTTP, "JSON", () -> enter(client("not-json", "demo"), "0"));
        refused(Code.HTTP, "invalid_client", () -> enter(client("demo", "wrong"), "0"));
        refused(Code.HTTP, "invalid_client", () -> enter(client(TangRath.DEFAULT_SCOPES, 1.3, true), "0"));
    }

    @Test
    void helpers() {
        assertEquals("399e80a07bd12a4020a68c710f02ef55", TangRath.encodeSecret(" demo\n"));
        assertThrows(IllegalArgumentException.class, () -> new TangRath.Config("a", "b", "c", "http://example.com"));
        assertFalse(new TangRath.Config("a", "hush", "c", TangRath.UAT).toString().contains("hush"));
        assertEquals("x-xxxx-xxxxx-01-9", TangRath.maskCitizenId("0000000000019"));
        assertEquals("x-xxxx-xxxxx-xx-x", TangRath.maskCitizenId("12"));
    }
}
