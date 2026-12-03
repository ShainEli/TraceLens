package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@RestController
@ConditionalOnProperty(name = "TL_PILOT_ENABLED", havingValue = "false", matchIfMissing = true)
class ImportController {
    record Request(String source, String claim) {}

    private final BatchImportService importer;
    private final WindowsQueryService queries;
    private final LinuxQueryService linuxQueries;
    private final MiddlewareQueryService middlewareQueries;
    private final DatabaseQueryService databaseQueries;
    private final EdrQueryService edrQueries;
    private final byte[] authorization;

    ImportController(BatchImportService importer, WindowsQueryService queries, LinuxQueryService linuxQueries,
                     MiddlewareQueryService middlewareQueries, DatabaseQueryService databaseQueries, EdrQueryService edrQueries,
                     @Value("${TL_IMPORT_TOKEN}") String token) {
        if (token.isBlank()) throw new IllegalArgumentException("TL_IMPORT_TOKEN is required");
        this.importer = importer;
        this.queries = queries;
        this.linuxQueries = linuxQueries;
        this.middlewareQueries = middlewareQueries;
        this.databaseQueries = databaseQueries;
        this.edrQueries = edrQueries;
        this.authorization = ("Bearer " + token).getBytes(StandardCharsets.UTF_8);
    }

    @PostMapping("/internal/windows/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void upload(@PathVariable UUID id, @RequestHeader(value = "Authorization", defaultValue = "") String header,
                    @RequestBody Request request) throws Exception {
        authorize(header);
        importer.run(BatchImportService.Module.WINDOWS, id, request);
    }

    @PostMapping("/internal/linux/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void uploadLinux(@PathVariable UUID id, @RequestHeader(value = "Authorization", defaultValue = "") String header,
                     @RequestBody Request request) throws Exception {
        authorize(header);
        importer.run(BatchImportService.Module.LINUX, id, request);
    }

    @PostMapping("/internal/middleware/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void uploadMiddleware(@PathVariable UUID id, @RequestHeader(value = "Authorization", defaultValue = "") String header,
                          @RequestBody Request request) throws Exception {
        authorize(header);
        importer.run(BatchImportService.Module.MIDDLEWARE, id, request);
    }

    @PostMapping("/internal/database/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void uploadDatabase(@PathVariable UUID id, @RequestHeader(value = "Authorization", defaultValue = "") String header,
                        @RequestBody Request request) throws Exception {
        authorize(header);
        importer.run(BatchImportService.Module.DATABASE, id, request);
    }

    @PostMapping("/internal/edr/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void uploadEdr(@PathVariable UUID id, @RequestHeader(value = "Authorization", defaultValue = "") String header,
                   @RequestBody Request request) throws Exception {
        authorize(header);
        importer.run(BatchImportService.Module.EDR, id, request);
    }

    @GetMapping("/internal/windows/batches")
    List<JsonNode> batches(@RequestHeader(value = "Authorization", defaultValue = "") String header) throws IOException {
        authorize(header);
        return queries.batches();
    }

    @PostMapping("/internal/windows/{batchId}/events")
    Map<String, Object> events(@PathVariable UUID batchId,
                               @RequestHeader(value = "Authorization", defaultValue = "") String header,
                               @RequestBody WindowsQueryService.Filters filters) {
        authorize(header);
        return queries.events(batchId, filters);
    }

    @GetMapping("/internal/windows/{batchId}/events/{eventId}")
    Map<String, Object> detail(@PathVariable UUID batchId, @PathVariable long eventId,
                               @RequestHeader(value = "Authorization", defaultValue = "") String header) throws IOException {
        authorize(header);
        return queries.detail(batchId, eventId);
    }

    @GetMapping("/internal/linux/batches")
    List<JsonNode> linuxBatches(@RequestHeader(value = "Authorization", defaultValue = "") String header) throws IOException {
        authorize(header);
        return linuxQueries.batches();
    }

    @PostMapping("/internal/linux/{batchId}/events")
    Map<String, Object> linuxEvents(@PathVariable UUID batchId,
                                    @RequestHeader(value = "Authorization", defaultValue = "") String header,
                                    @RequestBody LinuxQueryService.Filters filters) {
        authorize(header);
        return linuxQueries.events(batchId, filters);
    }

    @GetMapping("/internal/middleware/batches")
    List<JsonNode> middlewareBatches(@RequestHeader(value = "Authorization", defaultValue = "") String header)
            throws IOException {
        authorize(header);
        return middlewareQueries.batches();
    }

    @PostMapping("/internal/middleware/{batchId}/events")
    Map<String, Object> middlewareEvents(@PathVariable UUID batchId,
                                         @RequestHeader(value = "Authorization", defaultValue = "") String header,
                                         @RequestBody MiddlewareQueryService.Filters filters) {
        authorize(header);
        return middlewareQueries.events(batchId, filters);
    }

    @PostMapping("/internal/middleware/{batchId}/errors")
    Map<String, Object> middlewareErrors(@PathVariable UUID batchId,
                                         @RequestHeader(value = "Authorization", defaultValue = "") String header,
                                         @RequestBody MiddlewareQueryService.ErrorFilters filters) {
        authorize(header);
        return middlewareQueries.errors(batchId, filters);
    }

    @GetMapping("/internal/database/batches")
    List<JsonNode> databaseBatches(@RequestHeader(value = "Authorization", defaultValue = "") String header)
            throws IOException {
        authorize(header);
        return databaseQueries.batches();
    }

    @PostMapping("/internal/database/{batchId}/events")
    Map<String, Object> databaseEvents(@PathVariable UUID batchId,
                                      @RequestHeader(value = "Authorization", defaultValue = "") String header,
                                      @RequestBody DatabaseQueryService.Filters filters) {
        authorize(header);
        return databaseQueries.events(batchId, filters);
    }

    @GetMapping("/internal/edr/batches")
    List<JsonNode> edrBatches(@RequestHeader(value = "Authorization", defaultValue = "") String header) {
        authorize(header);
        return edrQueries.batches();
    }

    @GetMapping("/internal/edr/{batchId}/tables")
    Map<String, List<EdrQueryService.Table>> edrTables(@PathVariable UUID batchId,
            @RequestHeader(value = "Authorization", defaultValue = "") String header) {
        authorize(header);
        return edrQueries.tables(batchId);
    }

    @PostMapping("/internal/edr/{batchId}/rows")
    Map<String, Object> edrRows(@PathVariable UUID batchId,
            @RequestHeader(value = "Authorization", defaultValue = "") String header,
            @RequestBody EdrQueryService.Filters filters) {
        authorize(header);
        return edrQueries.rows(batchId, filters);
    }

    private void authorize(String header) {
        if (!MessageDigest.isEqual(authorization, header.getBytes(StandardCharsets.UTF_8))) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);
        }
    }

    @ExceptionHandler(ParserRunner.Failure.class)
    @ResponseStatus(HttpStatus.UNPROCESSABLE_ENTITY)
    String parserFailure(ParserRunner.Failure failure) { return failure.getMessage(); }

    // A BatchUpdateException may contain fully expanded SQL values. A malformed JSON
    // error may quote the evidence itself. Neither belongs in HTTP or container logs.
    @ExceptionHandler(org.springframework.dao.DataAccessException.class)
    @ResponseStatus(HttpStatus.INTERNAL_SERVER_ERROR)
    String databaseFailure() { return "DATABASE_ERROR"; }

    @ExceptionHandler({java.io.IOException.class, java.io.UncheckedIOException.class, IllegalArgumentException.class})
    @ResponseStatus(HttpStatus.UNPROCESSABLE_ENTITY)
    String artifactFailure() { return "INVALID_ARTIFACT"; }
}
