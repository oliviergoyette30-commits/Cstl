// SPDX-License-Identifier: Apache-2.0
package amthe;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** A AMTHE message (spec sections 2 and 3). */
public final class Message {
    public String version = "v5.0.0";
    public String mode = "A";
    public Map<String, String> meta = new LinkedHashMap<>();
    public Map<String, String> intent = new LinkedHashMap<>();
    public List<Map<String, String>> relations = new ArrayList<>();
}
