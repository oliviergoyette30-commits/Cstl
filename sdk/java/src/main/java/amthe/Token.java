// SPDX-License-Identifier: Apache-2.0
package amthe;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

/** An authorization signed by the server (spec section 7.3). A null optional field is absent. */
public final class Token {
    public static final String AUTHZ_VERSION = "amthe-authz-v1";

    public String agent, action, requestId, auditHash, signature;
    public long issuedAt, expiresAt;
    public String amount, agentKey, argsSha256, policyHash, mandate, onBehalfOf;

    public Token copy() {
        Token t = new Token();
        t.agent = agent; t.action = action; t.requestId = requestId; t.auditHash = auditHash; t.signature = signature;
        t.issuedAt = issuedAt; t.expiresAt = expiresAt; t.amount = amount; t.agentKey = agentKey;
        t.argsSha256 = argsSha256; t.policyHash = policyHash; t.mandate = mandate; t.onBehalfOf = onBehalfOf;
        return t;
    }

    /** The bytes the server signed. */
    public byte[] message() {
        StringBuilder b = new StringBuilder(AUTHZ_VERSION)
            .append("\nagent=").append(agent).append("\naction=").append(action).append("\nrequest_id=").append(requestId)
            .append("\nissued_at=").append(issuedAt).append("\nexpires_at=").append(expiresAt).append("\naudit_hash=").append(auditHash);
        String[][] opt = {{"amount", amount}, {"agent_key", agentKey}, {"args_sha256", argsSha256},
                          {"policy_hash", policyHash}, {"mandate", mandate}, {"on_behalf_of", onBehalfOf}};
        for (String[] kv : opt) if (kv[1] != null) b.append('\n').append(kv[0]).append('=').append(kv[1]);
        return b.toString().getBytes(StandardCharsets.UTF_8);
    }

    /** What the agent signs to present a bound token (amthe-proof-v2). */
    public byte[] proofMessage(byte[] body) {
        return ("amthe-proof-v2\nagent=" + agent + "\nrequest_id=" + requestId + "\naudit_hash=" + auditHash
            + "\nissued_at=" + issuedAt + "\nexpires_at=" + expiresAt + "\nbody_sha256=" + Json.sha256Hex(body))
            .getBytes(StandardCharsets.UTF_8);
    }

    /** The token of an action_authorization answer, or null. */
    public static Token fromFields(Map<String, String> f) {
        if (!"allowed".equals(f.get("decision"))) return null;
        for (String k : List.of("receiver", "action", "request_id", "issued_at", "expires_at", "audit_hash", "authorization")) {
            if (!f.containsKey(k)) return null;
        }
        Token t = new Token();
        try {
            t.issuedAt = Long.parseLong(f.get("issued_at"));
            t.expiresAt = Long.parseLong(f.get("expires_at"));
        } catch (NumberFormatException e) {
            return null;
        }
        t.agent = f.get("receiver"); t.action = f.get("action"); t.requestId = f.get("request_id");
        t.auditHash = f.get("audit_hash"); t.signature = f.get("authorization"); t.amount = f.get("amount");
        t.agentKey = f.get("agent_key"); t.argsSha256 = f.get("args_sha256"); t.policyHash = f.get("policy_hash");
        t.mandate = f.get("mandate"); t.onBehalfOf = f.get("on_behalf_of");
        return t;
    }
}
