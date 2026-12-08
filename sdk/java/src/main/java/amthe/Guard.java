// SPDX-License-Identifier: Apache-2.0
package amthe;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.function.DoubleSupplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Checks tokens in the system that executes, with the server public key obtained OUT OF BAND. */
public final class Guard {
    /** The call about to run. A null field is absent. */
    public static final class Call {
        public String agent, amount, proof;
        public byte[] body = new byte[0];
        /** The exact arguments about to run (Map, List, String, numbers, Boolean); required when the token binds them. */
        public Object args;
        public boolean hasArgs;

        public Call agent(String a) { agent = a; return this; }
        public Call amount(String a) { amount = a; return this; }
        public Call proof(String p, byte[] b) { proof = p; body = b; return this; }
        public Call body(byte[] b) { body = b; return this; }
        public Call args(Object a) { args = a; hasArgs = true; return this; }
    }

    private final String key;
    public double skew = 5;
    public DoubleSupplier clock = () -> System.currentTimeMillis() / 1000.0;
    // Closed by default (2026-12-08), like the Rust guard: a token not bound to
    // the agent's key (unbound_token) or without fixed arguments (unbound_args)
    // is refused. Set these to false, or AMTHE_REQUIRE_PROOF=0 /
    // AMTHE_REQUIRE_ARGS=0, to turn them off.
    public boolean requireProof = envFlag("AMTHE_REQUIRE_PROOF", true);
    public boolean requireArgs = envFlag("AMTHE_REQUIRE_ARGS", true);
    /** Server asked before running (purpose=token_status), or null. */
    public String onlineHost;
    public int onlinePort;
    private final Map<String, Long> used = new HashMap<>();

    /** 1/true/yes/on -> true, 0/false/no/off -> false, otherwise dflt. */
    static boolean envFlag(String name, boolean dflt) {
        String v = System.getenv(name);
        if (v == null) return dflt;
        v = v.trim().toLowerCase();
        if (v.equals("1") || v.equals("true") || v.equals("yes") || v.equals("on")) return true;
        if (v.equals("0") || v.equals("false") || v.equals("no") || v.equals("off")) return false;
        return dflt;
    }

    public Guard(String serverPublicKeyHex) {
        Signing.publicKeyFromHex(serverPublicKeyHex);
        this.key = serverPublicKeyHex.strip();
    }

    public Guard online(String host, int port) {
        onlineHost = host;
        onlinePort = port;
        return this;
    }

    private static final Pattern DEC = Pattern.compile("^(\\d*)(?:\\.(\\d*))?(?:[eE]([+-]?\\d+))?$");

    /** Exact decimal: "80" = "80.0" = "8e1". Null if unreadable. */
    public static String decimal(String x) {
        if (x == null) return null;
        String s = x.strip();
        boolean neg = false;
        if (s.startsWith("-")) { neg = true; s = s.substring(1); } else if (s.startsWith("+")) s = s.substring(1);
        Matcher m = DEC.matcher(s);
        if (!m.matches()) return null;
        String ip = m.group(1), fp = m.group(2) == null ? "" : m.group(2);
        if (ip.isEmpty() && fp.isEmpty()) return null;
        int exp = 0;
        if (m.group(3) != null) {
            try {
                exp = Integer.parseInt(m.group(3));
            } catch (NumberFormatException e) {
                return null;
            }
            if (Math.abs(exp) > 400) return null;
        }
        String digits = ip + fp;
        int point = ip.length() + exp;
        String i, f;
        if (point <= 0) { i = ""; f = "0".repeat(-point) + digits; }
        else if (point >= digits.length()) { i = digits + "0".repeat(point - digits.length()); f = ""; }
        else { i = digits.substring(0, point); f = digits.substring(point); }
        i = i.replaceFirst("^0+", "");
        f = f.replaceFirst("0+$", "");
        if (i.isEmpty() && f.isEmpty()) neg = false;
        return (neg ? "-" : "") + (i.isEmpty() ? "0" : i) + "." + f;
    }

    /** Throws Unauthorized if the token does not allow this call now; does not consume it. */
    public void check(Token t, String action, Call c) throws Unauthorized {
        if (c == null) c = new Call();
        if (t == null) throw new Unauthorized("no_token");
        if (!Signing.verifyHex(t.message(), t.signature, key)) throw new Unauthorized("bad_signature");
        if (!t.action.equals(action)) throw new Unauthorized("wrong_action");
        if (c.agent != null && !t.agent.equals(c.agent)) throw new Unauthorized("wrong_agent");
        if (t.amount != null || c.amount != null) {
            String a = decimal(c.amount), b = decimal(t.amount);
            if (a == null || b == null || !a.equals(b)) throw new Unauthorized("wrong_amount");
        }
        if (t.agentKey != null) {
            if (c.proof == null) throw new Unauthorized("proof_required");
            if (!Signing.verifyHex(t.proofMessage(c.body), c.proof, t.agentKey)) throw new Unauthorized("bad_proof");
        } else if (requireProof) throw new Unauthorized("unbound_token");
        if (t.argsSha256 != null) {
            String h = null;
            if (c.hasArgs) {
                try { h = Json.argsSha256(c.args); } catch (IllegalArgumentException e) { h = null; }
            }
            if (!t.argsSha256.equals(h)) throw new Unauthorized("wrong_args");
        } else if (requireArgs) throw new Unauthorized("unbound_args");
        double now = clock.getAsDouble();
        if (t.issuedAt > now + skew) throw new Unauthorized("not_yet_valid");
        if (now > t.expiresAt + skew) throw new Unauthorized("expired");
    }

    /** Runs fn ONLY with a valid token never used before; the token is consumed first. */
    public <T> T run(Token t, String action, Callable<T> fn, Call c) throws Exception {
        check(t, action, c);
        String k = t.agent + "\n" + t.requestId;
        synchronized (used) {
            double now = clock.getAsDouble();
            if (used.size() > 10000) used.values().removeIf(exp -> exp + skew < now);
            if (used.containsKey(k)) throw new Unauthorized("already_used");
            used.put(k, t.expiresAt);
        }
        if (onlineHost != null) {
            String st = liveStatus(t, true);
            if (!st.equals("valid")) throw new Unauthorized(st);
        }
        return fn.call();
    }

    /** Live state of the token (spec 7.6), signed by the server with a fresh nonce; "status_unavailable" otherwise. */
    public String liveStatus(Token t, boolean consume) {
        if (onlineHost == null) return "valid";
        byte[] nb = new byte[16];
        new SecureRandom().nextBytes(nb);
        String nonce = HexFormat.of().formatHex(nb);
        String text = "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=amthe_guard, produced_by=amthe_guard]\n"
            + "INTENT_PAYLOAD [purpose=token_status, sender=amthe_guard, receiver=server, audit_hash=" + t.auditHash
            + ", nonce=" + nonce + (consume ? ", consume=true" : "") + "]\n---END---\n";
        String raw;
        try {
            raw = Agent.sendRaw(text, onlineHost, onlinePort, 5000);
        } catch (Exception e) {
            return "status_unavailable";
        }
        Map<String, String> f = null;
        for (String line : raw.split("\n")) {
            if (line.startsWith("INTENT_PAYLOAD [")) {
                f = new HashMap<>();
                String body = line.substring("INTENT_PAYLOAD [".length()).replaceFirst("\\]$", "");
                for (String part : body.split(", ")) {
                    int i = part.indexOf('=');
                    if (i > 0) f.put(part.substring(0, i).strip(), part.substring(i + 1).strip());
                }
                break;
            }
        }
        if (f == null || !"token_status".equals(f.get("purpose")) || !nonce.equals(f.get("nonce")) || !t.auditHash.equals(f.get("audit_hash"))) {
            return "status_unavailable";
        }
        if (consume && !"true".equals(f.get("consume"))) return "status_unavailable";
        String msg = "amthe-token-status-v1\naudit_hash=" + t.auditHash + "\nstatus=" + f.get("status") + "\nnonce=" + nonce
            + "\nchecked_at=" + f.get("checked_at") + (consume ? "\nconsume=true" : "");
        if (!Signing.verifyHex(msg.getBytes(StandardCharsets.UTF_8), f.get("signature"), key)) return "status_unavailable";
        String st = f.get("status");
        if ("used".equals(st)) return "already_used";
        return switch (st == null ? "" : st) {
            case "valid", "expired", "revoked", "stopped", "unknown", "policy_changed" -> st;
            default -> "status_unavailable";
        };
    }
}
