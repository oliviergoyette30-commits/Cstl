package voidguard;

import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;

/** A registered VOIDGUARD agent with its own Ed25519 key. */
public final class Agent {
    public final String name;
    public final String publicKey;
    public String host;
    public int port;
    public int timeoutMs = 30000;
    private final PrivateKey key;

    /** Optional parts of an action_request. */
    public static final class Options {
        public String amount, approvalId, mandate;
        /** Bind the token to this agent's key: present prove(token, body). Defaults to VOIDGUARD_BIND_TOKENS. */
        public boolean bindKey = Guard.envTrue("VOIDGUARD_BIND_TOKENS");
        public boolean bindPolicy;
        public Object args;
        public boolean hasArgs;

        public Options amount(String a) { amount = a; return this; }
        public Options args(Object a) { args = a; hasArgs = true; return this; }
        public Options bindKey(boolean b) { bindKey = b; return this; }
        public Options mandate(String m) { mandate = m; return this; }
        public Options approvalId(String id) { approvalId = id; return this; }
        public Options bindPolicy(boolean b) { bindPolicy = b; return this; }
    }

    /** ~/.voidguard/agent_<name>.key, shared with the Python, TypeScript and Go SDKs. */
    public static Path defaultKeyFile(String name) {
        return Path.of(System.getProperty("user.home"), ".voidguard", "agent_" + name + ".key");
    }

    /** Reads the raw 32-byte key from keyFile (null: the default file), or creates it with mode 0600. */
    public Agent(String name, Path keyFile) throws IOException {
        Path file = keyFile != null ? keyFile : defaultKeyFile(name);
        byte[] seed;
        if (Files.exists(file)) {
            seed = Files.readAllBytes(file);
            if (new String(seed, 0, Math.min(seed.length, 37), StandardCharsets.US_ASCII).equals("-----BEGIN ENCRYPTED PRIVATE KEY-----")) {
                throw new IOException(file + " est chiffree : le SDK Java ne lit que les cles non chiffrees");
            }
            if (seed.length != 32) throw new IOException(file + " : 32 octets attendus");
        } else {
            seed = new byte[32];
            new SecureRandom().nextBytes(seed);
            Files.createDirectories(file.getParent());
            try {
                Files.setPosixFilePermissions(file.getParent(), PosixFilePermissions.fromString("rwx------"));
                Files.createFile(file, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
            } catch (UnsupportedOperationException e) {
                Files.createFile(file);
            }
            Files.write(file, seed);
        }
        this.name = name;
        this.key = Signing.privateKeyFromSeed(seed);
        this.publicKey = Signing.publicHexFromSeed(seed);
        String h = System.getenv("VOIDGUARD_HOST");
        this.host = h != null && !h.isEmpty() ? h : "127.0.0.1";
        String p = System.getenv("VOIDGUARD_PORT");
        this.port = p != null && !p.isEmpty() ? Integer.parseInt(p) : 5050;
    }

    private static String newId() {
        byte[] b = new byte[16];
        new SecureRandom().nextBytes(b);
        return HexFormat.of().formatHex(b);
    }

    /** A setting from the Java system property (e.g. -DVOIDGUARD_TLS_CA_PATH=...) or else the environment. */
    static String setting(String name) {
        String v = System.getProperty(name);
        return v != null ? v : System.getenv(name);
    }

    private static Socket open(String host, int port, int timeoutMs) throws Exception {
        Socket plain = new Socket();
        plain.connect(new InetSocketAddress(host, port), timeoutMs);
        plain.setSoTimeout(timeoutMs);
        String ca = setting("VOIDGUARD_TLS_CA_PATH");
        if (ca == null || ca.isEmpty()) return plain;
        // TLS, as in the other SDKs: VOIDGUARD_TLS_CA_PATH and VOIDGUARD_TLS_SERVER_NAME (localhost).
        // Mutual TLS (client certificate) is not supported by this SDK.
        KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
        ks.load(null, null);
        try (InputStream in = new FileInputStream(ca)) {
            int i = 0;
            for (Certificate c : CertificateFactory.getInstance("X.509").generateCertificates(in)) ks.setCertificateEntry("ca" + i++, c);
            if (i == 0) throw new IOException(ca + " : aucun certificat lisible");
        }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ks);
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, tmf.getTrustManagers(), null);
        String serverName = setting("VOIDGUARD_TLS_SERVER_NAME");
        if (serverName == null || serverName.isEmpty()) serverName = "localhost";
        SSLSocket s = (SSLSocket) ctx.getSocketFactory().createSocket(plain, serverName, port, true);
        SSLParameters params = s.getSSLParameters();
        params.setEndpointIdentificationAlgorithm("HTTPS");
        params.setServerNames(List.of(new SNIHostName(serverName)));
        params.setProtocols(new String[] {"TLSv1.3", "TLSv1.2"});
        s.setSSLParameters(params);
        s.startHandshake();
        return s;
    }

    /** Sends VOIDGUARD text and returns the answer up to ---END---. */
    public static String sendRaw(String text, String host, int port, int timeoutMs) throws Exception {
        try (Socket s = open(host, port, timeoutMs)) {
            OutputStream out = s.getOutputStream();
            out.write(text.getBytes(StandardCharsets.UTF_8));
            out.flush();
            InputStream in = s.getInputStream();
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            byte[] chunk = new byte[16384];
            while (!buf.toString(StandardCharsets.UTF_8).contains("---END---")) {
                int n = in.read(chunk);
                if (n < 0) throw new IOException("connexion fermee sans ---END---");
                buf.write(chunk, 0, n);
            }
            return buf.toString(StandardCharsets.UTF_8);
        }
    }

    /** Signed message: signs exactly what is sent. */
    public Message message(String purpose, List<Map<String, String>> relations, Map<String, String> intent) {
        Message m = new Message();
        m.meta.put("encoder", "voidguard-java");
        m.meta.put("produced_by", "voidguard-java");
        m.meta.put("public_key", publicKey);
        m.intent.put("purpose", purpose);
        m.intent.put("sender", name);
        m.intent.put("receiver", "server");
        if (intent != null) m.intent.putAll(intent);
        if (!m.intent.containsKey("request_id") && !m.intent.containsKey("msg_id")) m.intent.put("msg_id", newId());
        if (relations != null) m.relations.addAll(relations);
        m.intent.put("signature", Signing.signMessage(m, key));
        return m;
    }

    public Response send(String purpose, List<Map<String, String>> relations, Map<String, String> intent) throws Exception {
        return new Response(sendRaw(Wire.render(message(purpose, relations, intent)), host, port, timeoutMs));
    }

    /** Self-signed agent_register; true if accepted. */
    public boolean register() throws Exception {
        Map<String, String> in = new LinkedHashMap<>();
        in.put("name", name);
        in.put("capabilities", "communication");
        return "agent_register_ack".equals(send("agent_register", null, in).intent.get("purpose"));
    }

    public Response sendRelations(List<Map<String, String>> relations) throws Exception {
        return send("inform", relations, null);
    }

    /** Asks the server, BEFORE acting, whether action is allowed. */
    public Response requestAction(String action, Options o) throws Exception {
        if (o == null) o = new Options();
        Map<String, String> in = new LinkedHashMap<>();
        in.put("action", action);
        in.put("request_id", newId());
        if (o.amount != null) in.put("amount", o.amount);
        if (o.approvalId != null) in.put("approval_id", o.approvalId);
        if (o.bindKey) in.put("bind_key", "true");
        if (o.mandate != null) in.put("mandate", o.mandate);
        if (o.bindPolicy) in.put("bind_policy", "true");
        if (o.hasArgs) {
            byte[] c = Json.canonicalArgs(o.args);
            in.put("args_sha256", Json.sha256Hex(c));
            if (c.length <= 16384) in.put("args_b64", Base64.getUrlEncoder().withoutPadding().encodeToString(c));
        }
        return send("action_request", null, in);
    }

    /** The token signed by the server; throws ActionDenied otherwise. */
    public Token authorize(String action, Options o) throws Exception {
        Response r = requestAction(action, o);
        // The void allows nothing: "allowed" without its signed token is not allowed.
        Token t = "allowed".equals(r.intent.get("decision")) && r.intent.get("authorization") != null ? Token.fromFields(r.intent) : null;
        if (t == null) {
            String reason = r.intent.getOrDefault("reason", r.intent.getOrDefault("purpose", "refuse"));
            throw new ActionDenied(action, reason, r.intent.get("rule"), r.intent.get("approval_id"), r);
        }
        return t;
    }

    public Token authorize(String action) throws Exception {
        return authorize(action, new Options());
    }

    /** Proof of possession of a bound token over the exact request body (voidguard-proof-v2). */
    public String prove(Token t, byte[] body) {
        return Signing.sign(t.proofMessage(body), key);
    }

    /** Effective policy (section 8): the POLICY_RULE blocks. */
    public List<Map<String, String>> policy() throws Exception {
        Response r = send("policy_query", null, Map.of("request_id", newId()));
        if (!"policy".equals(r.intent.get("purpose"))) {
            throw new IllegalStateException("policy_query refuse : " + r.intent.getOrDefault("reason", r.intent.get("purpose")));
        }
        List<Map<String, String>> rules = new ArrayList<>();
        for (Wire.Block b : r.blocks) if (b.name().equals("POLICY_RULE")) rules.add(b.fields());
        return rules;
    }
}
