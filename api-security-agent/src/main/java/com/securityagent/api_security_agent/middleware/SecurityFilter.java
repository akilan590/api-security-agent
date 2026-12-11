package com.securityagent.api_security_agent.middleware;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityagent.api_security_agent.agent.ThreatDetector;
import com.securityagent.api_security_agent.service.ThreatService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Map;
import java.util.StringJoiner;
import java.util.regex.Pattern;

@Component
public class SecurityFilter extends OncePerRequestFilter {
    private static final int MAX_JSON_BYTES = 1024 * 1024;
    private static final Pattern CREDENTIAL_FIELD = Pattern.compile(
            "password|passwd|passphrase|credential|secret|token|apikey|authorization|cookie|jwt|privatekey|sessionid|^pwd$|^pin$|^otp$");

    private final ThreatDetector threatDetector;
    private final ThreatService threatService;
    private final ObjectMapper mapper;

    public SecurityFilter(ThreatDetector threatDetector, ThreatService threatService, ObjectMapper mapper) {
        this.threatDetector = threatDetector;
        this.threatService = threatService;
        this.mapper = mapper;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        var text = new StringJoiner("\n");
        try {
            collectQuery(request.getQueryString(), text);
        } catch (IllegalArgumentException malformedEncoding) {
            response.sendError(400, "Invalid query encoding");
            return;
        }

        HttpServletRequest downstream = request;
        String path = request.getRequestURI().substring(request.getContextPath().length());
        boolean manualAnalysis = "POST".equals(request.getMethod()) && "/ai/analyze".equals(path);
        if (!manualAnalysis && isJson(request.getContentType())) {
            byte[] body = request.getInputStream().readNBytes(MAX_JSON_BYTES + 1);
            if (body.length > MAX_JSON_BYTES) {
                response.sendError(413, "JSON body exceeds 1 MiB");
                return;
            }
            downstream = new BufferedJsonRequest(request, body);
            if (body.length > 0) {
                try {
                    JsonNode root = mapper.reader().with(DeserializationFeature.FAIL_ON_TRAILING_TOKENS,
                            DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY).readTree(body);
                    if (root instanceof com.fasterxml.jackson.databind.node.ObjectNode account
                            && (path.equals("/auth/login") || path.equals("/auth/register"))) {
                        account.remove("username");
                    }
                    collectJson(root, text);
                } catch (JsonProcessingException malformedJson) {
                    response.sendError(400, "Invalid JSON");
                    return;
                }
            }
        }

        if (text.length() > 0) {
            String ip = request.getRemoteAddr();
            String threat = threatDetector.detect(text.toString(), ip);
            if (!"SAFE".equals(threat)) {
                threatService.logThreat(ip, request.getRequestURI(), threat);
                response.setStatus(403);
                response.setContentType("application/json");
                mapper.writeValue(response.getOutputStream(),
                        Map.of("error", threat + " detected", "status", 403, "ip", ip));
                return;
            }
        }
        chain.doFilter(downstream, response);
    }

    private static boolean isJson(String contentType) {
        if (contentType == null) return false;
        String type = contentType.split(";", 2)[0].trim().toLowerCase(Locale.ROOT);
        return type.equals("application/json") || type.endsWith("+json");
    }

    private static boolean isCredentialField(String key) {
        String normalized = key.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]", "");
        return CREDENTIAL_FIELD.matcher(normalized).find();
    }

    private static void collectQuery(String query, StringJoiner text) {
        if (query == null) return;
        for (String part : query.split("&")) {
            String[] pair = part.split("=", 2);
            String key = URLDecoder.decode(pair[0], StandardCharsets.UTF_8);
            if (!isCredentialField(key)) {
                String value = pair.length == 2 ? key + "=" + URLDecoder.decode(pair[1], StandardCharsets.UTF_8) : key;
                if (!value.isBlank()) text.add(value);
            }
        }
    }

    private static void collectJson(JsonNode node, StringJoiner text) {
        if (node == null) return;
        if (node.isObject()) {
            node.fields().forEachRemaining(field -> {
                if (!isCredentialField(field.getKey())) collectJson(field.getValue(), text);
            });
        } else if (node.isArray()) {
            node.forEach(item -> collectJson(item, text));
        } else if (node.isTextual() && !node.textValue().isBlank()) {
            text.add(node.textValue());
        }
    }
}
