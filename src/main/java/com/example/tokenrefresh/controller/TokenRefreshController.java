package com.example.tokenrefresh.controller;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.core.io.Resource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.io.ByteArrayOutputStream;
import java.net.InetSocketAddress;
import java.net.ProxySelector;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

@RestController
@RequestMapping("/token")
public class TokenRefreshController {

    private final ObjectMapper mapper = new ObjectMapper();

    @PostMapping("/refresh")
    public ResponseEntity<Resource> refresh(@RequestParam("file") MultipartFile file) {
        try {
            if (isZipFile(file)) {
                return refreshZip(file);
            }
            return refreshJson(file.getBytes());
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new RuntimeException(e.getMessage(), e);
        }
    }

    private ResponseEntity<Resource> refreshJson(byte[] jsonBytes) throws Exception {
        RefreshedToken refreshedToken = refreshTokenJson(jsonBytes);
        ByteArrayResource resource = new ByteArrayResource(refreshedToken.bytes());

        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=" + refreshedToken.filename())
                .contentType(MediaType.APPLICATION_JSON)
                .contentLength(refreshedToken.bytes().length)
                .body(resource);
    }

    private ResponseEntity<Resource> refreshZip(MultipartFile file) throws Exception {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        int refreshedCount = 0;
        Set<String> usedFilenames = new HashSet<>();

        try (ZipInputStream zis = new ZipInputStream(file.getInputStream());
             ZipOutputStream zos = new ZipOutputStream(output, StandardCharsets.UTF_8)) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                if (entry.isDirectory() || !entry.getName().toLowerCase().endsWith(".json")) {
                    zis.closeEntry();
                    continue;
                }

                RefreshedToken refreshedToken = refreshTokenJson(zis.readAllBytes());
                ZipEntry newEntry = new ZipEntry(uniqueFilename(refreshedToken.filename(), usedFilenames));
                zos.putNextEntry(newEntry);
                zos.write(refreshedToken.bytes());
                zos.closeEntry();
                refreshedCount++;
                zis.closeEntry();
            }
        }

        if (refreshedCount == 0) {
            throw new RuntimeException("zip file does not contain any json token files");
        }

        String filename = "refreshed_tokens_" + OffsetDateTime.now()
                .format(DateTimeFormatter.ofPattern("yyyyMMdd_HHmmss")) + ".zip";
        byte[] bytes = output.toByteArray();
        ByteArrayResource resource = new ByteArrayResource(bytes);

        System.out.println("[+] Refreshed " + refreshedCount + " token file(s), output file: " + filename);

        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=" + filename)
                .contentType(MediaType.parseMediaType("application/zip"))
                .contentLength(bytes.length)
                .body(resource);
    }

    private RefreshedToken refreshTokenJson(byte[] jsonBytes) throws Exception {
        String content = new String(jsonBytes, StandardCharsets.UTF_8);
        JsonNode data = mapper.readTree(content);

        String clientId = extractClientId(data);
        String refreshToken = requiredText(data, "refresh_token");

        System.out.println("[*] Account: " + requiredText(data, "email"));
        System.out.println("[*] client_id: " + clientId);
        if (data.hasNonNull("expired")) {
            System.out.println("[*] Old expiry: " + data.get("expired").asText());
        }

        JsonNode result = callRefreshApi(refreshToken, clientId);

        ObjectNode newData = (ObjectNode) mapper.readTree(content);
        newData.put("access_token", requiredText(result, "access_token"));
        newData.put("last_refresh", OffsetDateTime.now().toString());

        if (result.has("expires_in")) {
            OffsetDateTime expired = OffsetDateTime.now()
                    .plusSeconds(result.get("expires_in").asLong());
            newData.put("expired", expired.toString());
            System.out.println("[+] New expiry: " + expired);
        }
        if (result.has("refresh_token")) {
            newData.put("refresh_token", result.get("refresh_token").asText());
        }
        if (result.has("id_token")) {
            newData.put("id_token", result.get("id_token").asText());
        }

        String filename = "APLUS-" + requiredText(data, "email").replace("@", "_") + ".json";
        byte[] bytes = mapper.writerWithDefaultPrettyPrinter().writeValueAsBytes(newData);

        System.out.println("[+] Refreshed successfully, output file: " + filename);

        return new RefreshedToken(filename, bytes);
    }

    private boolean isZipFile(MultipartFile file) {
        String filename = file.getOriginalFilename();
        String contentType = file.getContentType();
        return (filename != null && filename.toLowerCase().endsWith(".zip"))
                || "application/zip".equalsIgnoreCase(contentType)
                || "application/x-zip-compressed".equalsIgnoreCase(contentType);
    }

    private String uniqueFilename(String filename, Set<String> usedFilenames) {
        if (usedFilenames.add(filename)) {
            return filename;
        }

        int dotIndex = filename.lastIndexOf('.');
        String base = dotIndex > 0 ? filename.substring(0, dotIndex) : filename;
        String extension = dotIndex > 0 ? filename.substring(dotIndex) : "";
        int index = 2;
        String candidate;
        do {
            candidate = base + "-" + index + extension;
            index++;
        } while (!usedFilenames.add(candidate));
        return candidate;
    }

    private String extractClientId(JsonNode data) throws Exception {
        String idToken = requiredText(data, "id_token");
        String[] parts = idToken.split("\\.");
        if (parts.length < 2) {
            throw new RuntimeException("invalid id_token format, cannot parse payload");
        }

        byte[] payloadBytes = Base64.getUrlDecoder().decode(parts[1]);
        String payload = new String(payloadBytes, StandardCharsets.UTF_8);

        JsonNode payloadJson = mapper.readTree(payload);
        JsonNode aud = payloadJson.get("aud");
        if (aud == null) {
            throw new RuntimeException("missing aud field in id_token payload");
        }

        if (aud.isArray() && !aud.isEmpty()) {
            return aud.get(0).asText();
        }
        return aud.asText();
    }

    private JsonNode callRefreshApi(String refreshToken, String clientId) throws Exception {
        HttpClient client = HttpClient.newBuilder()
                .proxy(ProxySelector.of(new InetSocketAddress("127.0.0.1", 7890)))
                .connectTimeout(Duration.ofSeconds(30))
                .build();

        Map<String, String> body = Map.of(
                "grant_type", "refresh_token",
                "refresh_token", refreshToken,
                "client_id", clientId
        );

        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create("https://auth.openai.com/oauth/token"))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(mapper.writeValueAsString(body)))
                .timeout(Duration.ofSeconds(30))
                .build();

        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());

        if (response.statusCode() != 200) {
            throw new RuntimeException("refresh failed HTTP " + response.statusCode() + ": " + response.body());
        }

        return mapper.readTree(response.body());
    }

    private String requiredText(JsonNode node, String fieldName) {
        JsonNode value = node.get(fieldName);
        if (value == null || value.isNull() || value.asText().isBlank()) {
            throw new RuntimeException("missing required field: " + fieldName);
        }
        return value.asText();
    }

    @ExceptionHandler(RuntimeException.class)
    public ResponseEntity<Map<String, String>> handleError(RuntimeException e) {
        System.err.println("[!] Error: " + e.getMessage());
        return ResponseEntity.badRequest()
                .body(Map.of("error", e.getMessage()));
    }

    private record RefreshedToken(String filename, byte[] bytes) {
    }
}
