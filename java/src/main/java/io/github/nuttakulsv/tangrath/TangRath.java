package io.github.nuttakulsv.tangrath;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.github.nuttakulsv.tangrath.TangRathException.Code;
import java.io.IOException;
import java.io.Serializable;
import java.math.BigInteger;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.RSAPublicKeySpec;
import java.time.Duration;
import java.util.Base64;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.stream.Collectors;

/** Log in with Tang Rath (DGA Digital ID). Safe to share between threads; make one and keep it. */
public final class TangRath {
    public static final String PRODUCTION = "https://connect.egov.go.th";
    public static final String UAT = "https://connect.dga.or.th";
    public static final List<String> DEFAULT_SCOPES = List.of("openid", "citizen_id", "citizen_id_verified", "given_name", "family_name", "ial_level");

    /**
     * @param clientId the Consumer-Key from DGA
     * @param clientSecret the ConsumerSecret, exactly as DGA sent it; it is converted for you
     * @param redirectUri must match the one registered with DGA character for character
     * @param scopes "openid" is always added
     * @param issuer PRODUCTION, UAT or the address of the mock server
     * @param minIal people can open an account without proving who they are. Anyone below this level is refused, and so is
     *     a citizen ID that is not marked as verified. 0 lets everyone in
     * @param rawSecret true only if DGA tells you to send the secret without converting it
     */
    public record Config(String clientId, String clientSecret, String redirectUri, List<String> scopes, String issuer, double minIal, boolean rawSecret) {
        public Config {
            for (String s : new String[] {clientId, clientSecret, redirectUri, issuer}) {
                if (s == null || s.isBlank()) throw new IllegalArgumentException("clientId, clientSecret, redirectUri and issuer are required");
            }
            if (!(minIal >= 0)) throw new IllegalArgumentException("minIal must be a number");
            scopes = List.copyOf(scopes);
            issuer = issuer.replaceAll("/$", "");
            URI u = URI.create(issuer);
            if (!"https".equals(u.getScheme()) && !List.of("localhost", "127.0.0.1").contains(Objects.toString(u.getHost()))) {
                throw new IllegalArgumentException("issuer must use https");
            }
        }

        /** The default scopes, and only people at level 1.3 or above. */
        public Config(String clientId, String clientSecret, String redirectUri, String issuer) {
            this(clientId, clientSecret, redirectUri, DEFAULT_SCOPES, issuer, 1.3, false);
        }

        @Override
        public String toString() {
            return "Config[clientId=" + clientId + ", issuer=" + issuer + "]"; // a record would print the secret
        }
    }

    /** Keep this in the visitor's HTTP session between login() and callback(). */
    public record Session(String state, String nonce, String verifier) implements Serializable {}

    public record Login(String url, Session session) {}

    /** idToken is needed for logoutUrl(). refreshToken may be null. */
    public record Tokens(String accessToken, String idToken, String refreshToken) {}

    /** What DGA said about the person. Text you have no scope for is empty. */
    public record User(JsonNode claims) {
        public String get(String claim) {
            return Objects.toString(text(claims, claim), "");
        }

        public String sub() {
            return get("sub");
        }

        public String citizenId() {
            return get("citizen_id");
        }

        public boolean citizenIdVerified() {
            return "true".equalsIgnoreCase(get("citizen_id_verified"));
        }

        public String givenName() {
            return get("given_name");
        }

        public String familyName() {
            return get("family_name");
        }

        public String name() {
            return get("name").isEmpty() ? (givenName() + " " + familyName()).trim() : get("name");
        }

        /** Identity assurance level, such as 1.3 or 2.3. 0 when DGA did not say. */
        public double ial() {
            return get("ial_level").matches("\\d(\\.\\d+)?") ? Double.parseDouble(get("ial_level")) : 0;
        }
    }

    public record Result(User user, Tokens tokens) {}

    private record Keys(Map<String, PublicKey> byId, long fetched) {}

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();
    private static final long SKEW_SECONDS = 60;

    private final Config config;
    private final HttpClient http;
    private volatile Keys keys = new Keys(Map.of(), 0);

    public TangRath(Config config) {
        this(config, HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(15)).build());
    }

    public TangRath(Config config, HttpClient http) {
        this.config = Objects.requireNonNull(config);
        this.http = Objects.requireNonNull(http);
    }

    /** Redirect the visitor to url() and keep session() until the callback. */
    public Login login() {
        var session = new Session(random(), random(), random());
        var scopes = new LinkedHashSet<>(List.of("openid"));
        scopes.addAll(config.scopes());
        var q = new LinkedHashMap<String, String>();
        q.put("response_type", "code");
        q.put("client_id", config.clientId());
        q.put("redirect_uri", config.redirectUri());
        q.put("scope", String.join(" ", scopes));
        q.put("state", session.state());
        q.put("nonce", session.nonce());
        q.put("code_challenge", B64.encodeToString(hash("SHA-256", session.verifier())));
        q.put("code_challenge_method", "S256");
        return new Login(config.issuer() + "/connect/authorize?" + form(q), session);
    }

    /** Pass the query parameters of the callback (null when absent) and the session from login(). */
    public Result callback(String code, String state, String error, Session session) {
        if (session == null || session.state() == null || session.nonce() == null || session.verifier() == null || !session.state().equals(state)) {
            throw new TangRathException(Code.STATE, "login session is missing or does not match this callback");
        }
        if (error != null) throw new TangRathException(Code.DENIED, error);
        if (code == null || code.isEmpty()) throw new TangRathException(Code.STATE, "callback has no code");

        var q = new LinkedHashMap<String, String>();
        q.put("grant_type", "authorization_code");
        q.put("code", code);
        q.put("redirect_uri", config.redirectUri());
        q.put("code_verifier", session.verifier());
        q.put("client_id", config.clientId());
        q.put("client_secret", config.rawSecret() ? config.clientSecret() : encodeSecret(config.clientSecret()));
        var t = json(request("/connect/token").header("Content-Type", "application/x-www-form-urlencoded").POST(HttpRequest.BodyPublishers.ofString(form(q))));
        var tokens = new Tokens(text(t, "access_token"), text(t, "id_token"), text(t, "refresh_token"));
        if (tokens.accessToken() == null) throw new TangRathException(Code.HTTP, "DGA returned no access token");
        if (tokens.idToken() == null) throw new TangRathException(Code.TOKEN, "DGA did not return an ID token");
        var signed = verify(tokens.idToken(), session.nonce());

        // The ID token says who logged in. The personal data is at the userinfo endpoint.
        var info = json(request("/connect/userinfo").header("Authorization", "Bearer " + tokens.accessToken()));
        if (!text(signed, "sub").equals(text(info, "sub"))) throw new TangRathException(Code.TOKEN, "userinfo is about someone else");
        info.setAll(signed); // what is signed wins
        var user = new User(info);
        if (config.minIal() > 0) {
            if (user.ial() < config.minIal()) {
                throw new TangRathException(Code.IAL, "identity assurance level is " + (user.ial() == 0 ? "missing" : user.ial()) + ", at least " + config.minIal() + " is needed");
            }
            if (!user.citizenId().isEmpty() && !user.citizenIdVerified()) {
                throw new TangRathException(Code.IAL, "citizen ID is not marked as verified (is the citizen_id_verified scope there?)");
            }
        }
        return new Result(user, tokens);
    }

    /**
     * Redirect here after you have ended your own session. Without this the next person on the same computer can get in
     * without scanning. returnTo may be null, and must be registered with DGA if it is not.
     */
    public String logoutUrl(String idToken, String returnTo) {
        var q = new LinkedHashMap<String, String>();
        q.put("id_token_hint", idToken);
        if (returnTo != null) q.put("post_logout_redirect_uri", returnTo);
        return config.issuer() + "/connect/endsession?" + form(q);
    }

    private ObjectNode verify(String idToken, String nonce) {
        String[] parts = idToken.split("\\.", -1);
        JsonNode header;
        JsonNode c;
        byte[] signature;
        try {
            if (parts.length != 3) throw new IllegalArgumentException("expected three parts");
            header = JSON.readTree(Base64.getUrlDecoder().decode(parts[0]));
            c = JSON.readTree(Base64.getUrlDecoder().decode(parts[1]));
            signature = Base64.getUrlDecoder().decode(parts[2]);
        } catch (IOException | IllegalArgumentException e) {
            throw new TangRathException(Code.TOKEN, "malformed ID token", e);
        }
        if (!"RS256".equals(text(header, "alg"))) throw new TangRathException(Code.TOKEN, "ID token is not signed with RS256");

        PublicKey key = key(Objects.toString(text(header, "kid")));
        boolean ok;
        try {
            var s = Signature.getInstance("SHA256withRSA");
            s.initVerify(key);
            s.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
            ok = s.verify(signature);
        } catch (GeneralSecurityException e) {
            throw new TangRathException(Code.TOKEN, "ID token signature is not valid", e);
        }
        if (!ok || !(c instanceof ObjectNode claims)) throw new TangRathException(Code.TOKEN, "ID token signature is not valid");

        long now = System.currentTimeMillis() / 1000;
        JsonNode aud = c.path("aud");
        boolean forUs = aud.isTextual() ? config.clientId().equals(aud.asText()) : aud.isArray() && !aud.isEmpty();
        if (aud.isArray()) for (JsonNode a : aud) forUs &= a.isTextual() && config.clientId().equals(a.asText());
        String problem =
                !config.issuer().equals(text(c, "iss")) ? "issuer"
                : !forUs ? "audience"
                : !c.path("exp").isNumber() || c.path("exp").asLong() < now - SKEW_SECONDS ? "expiry"
                : !c.path("iat").isNumber() || c.path("iat").asLong() > now + SKEW_SECONDS ? "issue time"
                : !nonce.equals(text(c, "nonce")) ? "nonce"
                : text(c, "sub") == null || text(c, "sub").isEmpty() ? "subject"
                : null;
        if (problem != null) throw new TangRathException(Code.TOKEN, "ID token has a wrong " + problem);
        return claims;
    }

    private PublicKey key(String kid) {
        // Hourly, so that a key DGA withdraws stops being trusted. Unknown key IDs also
        // trigger a refresh, at most once a minute. No lock: fetching twice does no harm.
        var current = keys;
        long age = System.currentTimeMillis() - current.fetched();
        if (age > 3_600_000 || (!current.byId().containsKey(kid) && age > 60_000)) {
            var found = new HashMap<String, PublicKey>();
            for (JsonNode k : json(request("/.well-known/openid-configuration/jwks")).path("keys")) {
                if (!"RSA".equals(text(k, "kty"))) continue;
                try {
                    var n = new BigInteger(1, Base64.getUrlDecoder().decode(text(k, "n")));
                    var e = new BigInteger(1, Base64.getUrlDecoder().decode(text(k, "e")));
                    if (n.bitLength() >= 2048) found.put(text(k, "kid"), KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(n, e)));
                } catch (GeneralSecurityException | RuntimeException e) {
                    throw new TangRathException(Code.HTTP, "DGA returned a signing key that cannot be read", e);
                }
            }
            current = new Keys(found, System.currentTimeMillis());
            keys = current;
        }
        var key = current.byId().get(kid);
        if (key == null) throw new TangRathException(Code.TOKEN, "ID token is signed with an unknown key");
        return key;
    }

    private HttpRequest.Builder request(String path) {
        return HttpRequest.newBuilder(URI.create(config.issuer() + path)).timeout(Duration.ofSeconds(15));
    }

    private ObjectNode json(HttpRequest.Builder request) {
        HttpResponse<String> res;
        try {
            res = http.send(request.build(), HttpResponse.BodyHandlers.ofString());
        } catch (IOException e) {
            throw new TangRathException(Code.HTTP, "could not reach DGA", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new TangRathException(Code.HTTP, "interrupted while waiting for DGA", e);
        }
        var body = res.body();
        if (res.statusCode() != 200) {
            throw new TangRathException(Code.HTTP, "DGA answered " + res.statusCode() + ": " + body.substring(0, Math.min(300, body.length())));
        }
        try {
            if (JSON.readTree(body) instanceof ObjectNode v) return v;
        } catch (IOException e) {
            throw new TangRathException(Code.HTTP, "DGA did not answer with a JSON object", e);
        }
        throw new TangRathException(Code.HTTP, "DGA did not answer with a JSON object");
    }

    private static String form(Map<String, String> q) {
        return q.entrySet().stream()
                .map(e -> e.getKey() + "=" + URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8))
                .collect(Collectors.joining("&"));
    }

    private static String text(JsonNode n, String field) {
        return n.path(field).isValueNode() && !n.path(field).isNull() ? n.get(field).asText() : null;
    }

    private static String random() {
        byte[] b = new byte[32];
        RANDOM.nextBytes(b);
        return B64.encodeToString(b);
    }

    private static byte[] hash(String algorithm, String s) {
        try {
            return MessageDigest.getInstance(algorithm).digest(s.getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * DGA's own PHP and .NET samples run the secret through MD5 with the salt "EGA" seven times before they send it.
     * It is their format, not a way to protect anything. Use this when you log in with another library, such as Spring Security.
     */
    public static String encodeSecret(String secret) {
        String s = secret.trim();
        for (int i = 0; i < 7; i++) s = HexFormat.of().formatHex(hash("MD5", s + "EGA"));
        return s;
    }

    /** Hides all but the last three digits, for logs and screens. */
    public static String maskCitizenId(String id) {
        return id != null && id.matches("[0-9]{13}") ? "x-xxxx-xxxxx-" + id.substring(10, 12) + "-" + id.charAt(12) : "x-xxxx-xxxxx-xx-x";
    }
}
