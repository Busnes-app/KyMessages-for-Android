package org.kysecurity.messages.core;

import com.code_intelligence.jazzer.junit.FuzzTest;

public class PairPayloadFuzzTest {
    @FuzzTest(maxDuration = "20s")
    public void parse(String input) {
        if (input == null) {
            return;
        }
        PairPayload parsed = PairPayload.Companion.parse(input, false);
        if (parsed != null) {
            if (!parsed.getOrigin().startsWith("https://")) {
                throw new AssertionError("Non-HTTPS origin accepted: " + parsed.getOrigin());
            }
            if (parsed.getSecret().length() != 48) {
                throw new AssertionError("Unexpected secret length: " + parsed.getSecret().length());
            }
            if (parsed.getPin() != null && !TlsPins.INSTANCE.valid(parsed.getPin())) {
                throw new AssertionError("Invalid pin accepted: " + parsed.getPin());
            }
        }
    }
}
