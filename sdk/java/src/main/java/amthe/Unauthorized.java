// SPDX-License-Identifier: Apache-2.0
package amthe;

/** The guard refuses to execute; reason is a verdict of the spec (bad_signature, wrong_amount, already_used...). */
public final class Unauthorized extends Exception {
    public final String reason;

    public Unauthorized(String reason) {
        super("action refusee : " + reason);
        this.reason = reason;
    }
}
