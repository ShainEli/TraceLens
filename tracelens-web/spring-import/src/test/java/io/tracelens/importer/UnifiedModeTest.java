package io.tracelens.importer;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Unified unified-deployment invariants: the dedicated-pilot restrictions are lifted only when
 * TL_UNIFIED is set, legacy pilot configurations keep rejecting the combined flags, and
 * per-module Analysis views confine fusion/tiered to Windows.
 */
class UnifiedModeTest {

    private Mode mode(boolean unified, String governance, String cross, String collab,
                            boolean fusion, boolean tiered) {
        return new Mode("candidate", "A", true, true, "windows",
                governance, cross, collab, fusion, tiered, unified);
    }

    @Test void unifiedAcceptsCrossCollabAndWriteGovernance() {
        var unified = mode(true, "write", "evidence", "reports", true, true);
        assertTrue(unified.unified());
        assertEquals(java.util.List.of("windows", "linux", "edr", "middleware", "database"), unified.modules());
        assertTrue(unified.fusion());
        assertTrue(unified.tiered());
    }

    @Test void legacyPilotsStillRequireDedicatedIsolation() {
        assertThrows(IllegalArgumentException.class, () -> mode(false, "write", "evidence", "reports", false, false));
        assertThrows(IllegalArgumentException.class, () -> mode(false, "read-only", "evidence", "off", false, false));
        assertThrows(IllegalArgumentException.class, () -> mode(false, "read-only", "off", "reports", false, false));
        // The untouched legacy combination must keep constructing.
        assertDoesNotThrow(() -> mode(false, "read-only", "off", "off", false, false));
    }

    @Test void moduleViewsConfineFusionAndTieredToWindows() {
        var unified = mode(true, "write", "evidence", "reports", true, true);
        var windows = unified.forModule("windows");
        var linux = unified.forModule("linux");
        assertTrue(windows.fusion());
        assertTrue(windows.tiered());
        assertFalse(linux.fusion());
        assertFalse(linux.tiered());
        assertEquals("linux", linux.module());
        assertEquals(unified.replica(), linux.replica());
        assertThrows(IllegalArgumentException.class, () -> unified.forModule("customer"));
        assertThrows(IllegalArgumentException.class,
                () -> mode(false, "read-only", "off", "off", false, false).forModule("linux"));
    }

    @Test void legacyNonWindowsModuleStillRejectsFusionFlags() {
        assertThrows(IllegalArgumentException.class, () -> new Mode("candidate", "A", true, true,
                "linux", "read-only", "off", "off", true, false, false));
    }

    @Test void customerModeRelaxesOnlyUnderUnified() {
        assertDoesNotThrow(() -> new CustomerMode("candidate", "A", true, true,
                "write", "evidence", "reports", true));
        assertThrows(IllegalArgumentException.class, () -> new CustomerMode("candidate", "A", true, true,
                "write", "evidence", "reports", false));
        var relaxed = new CustomerMode("candidate", "A", true, true, "write", "evidence", "reports", true);
        assertTrue(relaxed.unified());
    }

    @Test void unifiedTransportAcceptsOperatorEndpointsAndLegacyStaysLoopback() {
        var json = new ObjectMapper();
        var unified = mode(true, "write", "evidence", "reports", false, false);
        assertDoesNotThrow(() -> new Transport(json, "https://models.internal/v1/chat/completions",
                "secret", unified));
        assertDoesNotThrow(() -> new Transport(json, "http://10.0.0.8:8080/v1/chat/completions",
                "secret", unified));
        assertDoesNotThrow(() -> new Transport(json, "http://models.internal/v1/chat/completions",
                "secret", unified));
        var legacy = mode(false, "read-only", "off", "off", false, false);
        assertThrows(IllegalArgumentException.class,
                () -> new Transport(json, "https://models.internal/v1/chat/completions", "secret", legacy));
    }
}
