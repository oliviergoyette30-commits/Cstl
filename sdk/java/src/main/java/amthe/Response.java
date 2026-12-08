// SPDX-License-Identifier: Apache-2.0
package amthe;

import java.util.List;
import java.util.Map;

/** A parsed answer from the server. */
public final class Response {
    public final String raw;
    public final List<Wire.Block> blocks;
    public final Map<String, String> meta, intent, audit;

    public Response(String raw) {
        this.raw = raw;
        this.blocks = Wire.parse(raw);
        this.meta = Wire.first(blocks, "META");
        this.intent = Wire.first(blocks, "INTENT_PAYLOAD");
        this.audit = Wire.first(blocks, "AUDIT");
    }
}
