package com.f5bigiprest.automation.rest;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

class BigIpServiceTest {

    @Test
    void parsesDestinations() {
        assertArrayEquals(new String[] {"10.1.1.1", "443"}, BigIpService.parseDestination("/Common/10.1.1.1:443"));
        assertArrayEquals(new String[] {"10.1.1.1%2", "443"}, BigIpService.parseDestination("/Prod/10.1.1.1%2:https"));
        assertArrayEquals(new String[] {"0.0.0.0", "0"}, BigIpService.parseDestination("/Common/0.0.0.0:any"));
        assertNull(BigIpService.parseDestination("/Common/2001:db8::1.443"), "IPv6 is skipped");
        assertNull(BigIpService.parseDestination("/Common/10.1.1.1:no-such-service"));
    }

    @Test
    void normalisesFingerprints() {
        assertEquals("ABCDEF01", BigIpRestClient.normalizeFingerprint("SHA256/ab:cd:ef:01"));
        assertEquals("ABCDEF01", BigIpRestClient.normalizeFingerprint(" abcdef01 "));
    }

    @Test
    void tildeEncodesFullPaths() {
        assertEquals("~Common~vs_1", BigIpRestClient.tilde("/Common/vs_1"));
        assertEquals("~Common~app.app~vs%201", BigIpRestClient.tilde("Common/app.app/vs 1"));
    }

    @Test
    void copiedProfileLosesIdentityAndReferences() {
        final ObjectNode src = new ObjectMapper().createObjectNode();
        src.put("kind", "k").put("name", "p").put("fullPath", "/Common/p").put("selfLink", "x").put("ciphers", "DEFAULT")
                .put("cert", "/Common/a.crt");
        src.putObject("defaultsFromReference").put("link", "x");
        src.putArray("certKeyChain").addObject().put("cert", "/Common/a.crt").putObject("certReference").put("link", "y");
        final ObjectNode copy = BigIpService.copyProfile(src, null);
        assertEquals("DEFAULT", copy.path("ciphers").asText());
        for (String gone : new String[] {"kind", "name", "fullPath", "selfLink", "cert", "certKeyChain", "defaultsFromReference"}) {
            assertFalse(copy.has(gone), gone);
        }
        assertEquals("false", copy.path("inheritCertkeychain").asText());
    }

    @Test
    void copiedProfileKeepsOnlyWhatDiffersFromTheParent() {
        final ObjectMapper m = new ObjectMapper();
        final ObjectNode parent = m.createObjectNode().put("ciphers", "DEFAULT").put("renegotiation", "enabled")
                .put("defaultsFrom", "none");
        final ObjectNode src = m.createObjectNode().put("name", "p").put("defaultsFrom", "/Common/clientssl")
                .put("ciphers", "ECDHE").put("renegotiation", "enabled").put("description", "mine");
        final ObjectNode copy = BigIpService.copyProfile(src, parent);
        assertEquals("ECDHE", copy.path("ciphers").asText());
        assertEquals("mine", copy.path("description").asText());
        assertEquals("/Common/clientssl", copy.path("defaultsFrom").asText(), "the parent link is always kept");
        assertFalse(copy.has("renegotiation"), "equal to the parent: stays inherited");
    }

    @Test
    void soapFaultTextIsShortened() {
        assertEquals("Not Found", com.f5bigiprest.automation.rest.BigIpSoapClient.summarize(
                "Exception caught in X\nException: Common::OperationFailed\n\tprimary_error_code : -2\n\terror_string         : Not Found"));
    }

    @Test
    void decodesBase64PasswordsOnlyWhenEncoded() {
        assertEquals("cert-pass!", Session.decode("Y2VydC1wYXNzIQ=="));
        assertEquals("plain-pass!", Session.decode("plain-pass!"));
        assertTrue(Session.decode("not base64 at all").contains(" "));
    }

    @Test
    void splitsFullPaths() {
        assertArrayEquals(new String[] {"Common", "vs"}, BigIpService.splitFullPath("/Common/vs"));
        assertArrayEquals(new String[] {"Prod", "app.app/vs"}, BigIpService.splitFullPath("/Prod/app.app/vs"));
    }
}
