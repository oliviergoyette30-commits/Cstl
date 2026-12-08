// SPDX-License-Identifier: Apache-2.0
package amthe;

/** The server refused the action, or did not give a full signed token. approvalId is set when a human must approve. */
public final class ActionDenied extends Exception {
    public final String action, reason, rule, approvalId;
    public final Response response;

    public ActionDenied(String action, String reason, String rule, String approvalId, Response response) {
        super("action " + action + " refusee : " + reason + (rule != null ? " (" + rule + ")" : ""));
        this.action = action;
        this.reason = reason;
        this.rule = rule;
        this.approvalId = approvalId;
        this.response = response;
    }
}
