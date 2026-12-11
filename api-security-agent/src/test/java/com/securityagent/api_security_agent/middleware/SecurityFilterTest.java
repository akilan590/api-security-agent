package com.securityagent.api_security_agent.middleware;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityagent.api_security_agent.agent.ThreatDetector;
import com.securityagent.api_security_agent.service.ThreatService;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class SecurityFilterTest {
    private final ThreatDetector detector = mock(ThreatDetector.class);
    private final ThreatService threats = mock(ThreatService.class);
    private final SecurityFilter filter = new SecurityFilter(detector, threats, new ObjectMapper());
    private final MockFilterChain chain = new MockFilterChain();
    private final MockHttpServletResponse response = new MockHttpServletResponse();

    private MockHttpServletRequest json(String path, String body) {
        var request = new MockHttpServletRequest("POST", path);
        request.setContentType("application/json; charset=UTF-8");
        request.setContent(body.getBytes(StandardCharsets.UTF_8));
        return request;
    }

    @Test
    void inspectsNestedTextAndPreservesOriginalBody() throws Exception {
        String body = """
                {"notes":["weather",{"message":"report","access_token":"private"}],"apiKey":{"value":"private"}}
                """;
        var request = json("/messages", body);
        request.setQueryString("page=one&password=private");
        String expected = "page=one\nweather\nreport";
        when(detector.detect(expected, request.getRemoteAddr())).thenReturn("SAFE");

        filter.doFilter(request, response, chain);

        verify(detector).detect(expected, request.getRemoteAddr());
        assertArrayEquals(body.getBytes(StandardCharsets.UTF_8), chain.getRequest().getInputStream().readAllBytes());
    }

    @Test
    void blockedBodyIsLoggedAndNeverReachesController() throws Exception {
        var request = json("/messages", "{\"note\":\"example\"}");
        when(detector.detect("example", request.getRemoteAddr())).thenReturn("UNKNOWN_ATTACK");
        filter.doFilter(request, response, chain);
        assertEquals(403, response.getStatus());
        assertNull(chain.getRequest());
        verify(threats).logThreat(request.getRemoteAddr(), "/messages", "UNKNOWN_ATTACK");
    }

    @Test
    void credentialsAloneDoNotCallDetector() throws Exception {
        var request = json("/auth/login", "{\"username\":\"user\",\"password\":\"private\"}");
        filter.doFilter(request, response, chain);
        verifyNoInteractions(detector);
        assertNotNull(chain.getRequest());
    }

    @Test
    void manualAnalysisBodyIsLeftToItsController() throws Exception {
        var request = json("/ai/analyze", "{\"input\":\"example\"}");
        filter.doFilter(request, response, chain);
        verifyNoInteractions(detector);
        assertSame(request, chain.getRequest());
    }
}
