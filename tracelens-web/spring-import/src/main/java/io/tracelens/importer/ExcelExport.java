package io.tracelens.importer;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.ObjectReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.math.BigDecimal;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import javax.sql.DataSource;
import org.springframework.stereotype.Component;

@Component
class ExcelExport {
    record Result(long matching, long exported, List<Sheet> sheets) {}
    record Sheet(String name, long matching, long exported) {}
    private record Feed(String label, List<String> headers, String postgresTable, String sqliteTable,
                        String postgresColumns, String sqliteColumns, String order,
                        String postgresSearch, List<String> sqliteSearch, String sqliteFts,
                        Set<Integer> legacyTextBlobs, boolean formatTimeColumn) {}
    private record Selection(String from, List<Object> bindings) {}
    private record EdrTable(String name, List<String> columns) {}

    private static final int ROWS_PER_SHEET = 200_000;
    private static final int MAX_CELL = 32_767;
    private static final int MAX_COLUMNS = 16_384;
    private static final String UNKNOWN_TIME_TEXT = "未知时间";
    private static final DateTimeFormatter TIME_FORMAT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
    private static final String LIKE = " LIKE ? ESCAPE '\\'";
    private static final String ILIKE = " ILIKE ? ESCAPE '\\'";
    private static final String DESCENDING = "time DESC,id DESC";
    private static final LinkOption NO_LINKS = LinkOption.NOFOLLOW_LINKS;
    private static final Feed WINDOWS = new Feed(
            "Windows事件", List.of("时间", "文件", "事件ID", "摘要", "用户", "源IP", "登录类型"),
            "ev_windows", "windows_event", "time,source_file,event_id,summary,username,ip,login_type",
            "time,source_file,event_id,summary,user,ip,login_type", DESCENDING, "search_text",
            List.of("summary", "data_json", "ip", "user", "provider", "CAST(event_id AS TEXT)"), "win_fts", Set.of(), true);
    private static final Feed LINUX = new Feed(
            "Linux事件", List.of("时间", "类别", "类型", "摘要", "用户", "IP", "路径"),
            "ev_linux", "linux_event", "time,source,kind,summary,username,ip,path",
            "time,source,kind,summary,user,ip,path", DESCENDING, "search_text",
            List.of("summary", "content", "path", "ip", "user"), "linux_fts", Set.of(), true);
    private static final Feed ACCESS = new Feed("中间件访问日志",
            List.of("时间", "源IP", "源端口", "方法", "URI", "状态码", "请求大小", "响应大小",
                    "Referer", "UserAgent", "中间件类型"),
            "ev_middleware", "MiddlewareAccessLog",
            "time,source_ip,source_port,method,uri,status,request_size,response_size,referer,user_agent,middleware_type",
            "时间 AS time,源IP,源端口,方法,URI,状态码,请求大小,响应大小,Refer,UserAgent,中间件类型",
            DESCENDING, "search_text",
            List.of("CAST(URI AS TEXT)", "源IP", "CAST(UserAgent AS TEXT)", "CAST(Refer AS TEXT)", "方法"),
            "log_fts", Set.of(5, 9, 10), true);
    private static final Feed ERRORS = new Feed(
            "中间件错误日志", List.of("文件", "行号", "类型", "IP", "内容"),
            "ev_middleware_errors", "MiddlewareErrorEvent", "file,line_no,kind,ip,content",
            "file,line_no,kind,ip,content", "id ASC", "content", List.of("content"), null, Set.of(), false);
    private static final Feed DATABASE = new Feed(
            "数据库日志", List.of("时间", "来源", "类别", "IP", "用户", "程序", "服务", "摘要"),
            "ev_database", "database_event", "time,source,kind,ip,username,program,service,summary",
            "time,source,kind,ip,user,program,service,summary", "time ASC,id ASC", "search_text",
            List.of("content", "summary", "program", "ip"), null, Set.of(), true);

    private final DataSource postgres;
    private final ObjectReader json;

    ExcelExport(DataSource postgres, ObjectMapper json) {
        this.postgres = postgres;
        this.json = json.reader().with(DeserializationFeature.USE_BIG_DECIMAL_FOR_FLOATS);
    }

    public Result write(String module, UUID publishedBatch, Path legacySqlite, String q, Path destination)
            throws IOException {
        if ((publishedBatch == null) == (legacySqlite == null)) {
            throw new IllegalArgumentException("One Excel batch source is required");
        }
        List<Feed> feeds = switch (module) {
            case "windows" -> List.of(WINDOWS);
            case "linux" -> List.of(LINUX);
            case "middleware" -> List.of(ACCESS, ERRORS);
            case "database" -> List.of(DATABASE);
            case "edr" -> List.of();
            default -> throw new IllegalArgumentException("Unsupported Excel batch module");
        };
        Path target = destination.toAbsolutePath().normalize();
        if (Files.exists(target, NO_LINKS)) throw new java.nio.file.FileAlreadyExistsException(target.toString());
        Path scratch = Files.createTempFile(target.getParent(), ".tracelens-excel-", ".part");
        try {
            Result result;
            try (var conn = open(publishedBatch, legacySqlite);
                 var workbook = new Workbook(Files.newOutputStream(scratch), ROWS_PER_SHEET)) {
                String filter = q == null ? "" : q;
                if ("edr".equals(module)) {
                    writeEdr(conn, publishedBatch, filter, workbook);
                } else {
                    for (Feed feed : feeds) writeFeed(conn, publishedBatch, filter, workbook, feed);
                }
                result = workbook.finish();
                conn.rollback();
            }
            Files.move(scratch, target);
            return result;
        } catch (SQLException error) {
            throw new IOException("Unable to stream the selected batch to Excel", error);
        } finally {
            Files.deleteIfExists(scratch);
        }
    }

    private Connection open(UUID published, Path sqlite) throws SQLException, IOException {
        Connection connection;
        if (published == null) {
            if (!Files.isRegularFile(sqlite, NO_LINKS)) throw new IOException("Legacy SQLite source unavailable");
            for (String suffix : List.of("-journal", "-wal", "-shm")) {
                if (Files.isSymbolicLink(sqlite.resolveSibling(sqlite.getFileName() + suffix))) {
                    throw new IOException("Invalid legacy SQLite sidecar");
                }
            }
            connection = DriverManager.getConnection("jdbc:sqlite:" + sqlite.toUri().toASCIIString() + "?mode=ro");
        } else {
            connection = postgres.getConnection();
        }
        try {
            if (published == null) {
                try (var settings = connection.createStatement()) {
                    settings.execute("PRAGMA query_only=ON");
                    settings.execute("PRAGMA trusted_schema=OFF");
                }
            } else {
                connection.setReadOnly(true);
                connection.setTransactionIsolation(Connection.TRANSACTION_REPEATABLE_READ);
            }
            connection.setAutoCommit(false);
            return connection;
        } catch (SQLException error) {
            try {
                connection.close();
            } catch (SQLException close) {
                error.addSuppressed(close);
            }
            throw error;
        }
    }

    private void writeFeed(Connection conn, UUID batch, String q, Workbook workbook, Feed feed)
            throws SQLException, IOException {
        if (batch == null && feed == ERRORS && !tableExists(conn, feed.sqliteTable())) {
            workbook.start(feed.label(), feed.headers(), 0);
            workbook.end();
            return;
        }
        boolean legacy = batch == null;
        Selection selection = feedSelection(conn, batch, q, feed);
        String select = "SELECT " + (legacy ? feed.sqliteColumns() : feed.postgresColumns())
                + selection.from() + " ORDER BY " + feed.order();
        stream(conn, workbook, feed.label(), feed.headers(), selection, select, !legacy, (row, index) -> {
            Object cell = row.getObject(index);
            if (feed.formatTimeColumn() && index == 1) {
                return formatExcelTime(cell, ZoneId.systemDefault());
            }
            if (legacy && cell instanceof byte[] bytes && feed.legacyTextBlobs().contains(index)) {
                try {
                    return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString();
                } catch (CharacterCodingException invalidText) {
                    return bytes;
                }
            }
            return cell;
        });
    }

    static String formatExcelTime(Object value, ZoneId zone) {
        if (value == null) return UNKNOWN_TIME_TEXT;
        long ts;
        if (value instanceof Number number) {
            ts = number.longValue();
        } else if (value instanceof String text) {
            String trimmed = text.trim();
            if (trimmed.isEmpty()) return UNKNOWN_TIME_TEXT;
            try {
                ts = Long.parseLong(trimmed);
            } catch (NumberFormatException nonNumeric) {
                return text;
            }
        } else {
            return UNKNOWN_TIME_TEXT;
        }
        if (ts <= 0) return UNKNOWN_TIME_TEXT;
        return Instant.ofEpochSecond(ts).atZone(zone).format(TIME_FORMAT);
    }

    private Selection feedSelection(Connection conn, UUID batch, String q, Feed feed) throws SQLException {
        if (batch != null) {
            String filter = q.isEmpty() ? "" : " AND " + feed.postgresSearch() + ILIKE;
            return new Selection(" FROM " + feed.postgresTable() + " WHERE batch_id=?" + filter,
                    q.isEmpty() ? List.of(batch) : List.of(batch, QueryPredicates.literalPattern(q)));
        }
        String from = " FROM " + feed.sqliteTable();
        if (q.isEmpty()) return new Selection(from, List.of());
        if (feed.sqliteFts() != null && q.codePointCount(0, q.length()) >= 3 && tableExists(conn, feed.sqliteFts())) {
            String index = feed.sqliteFts();
            String fts = " WHERE id IN (SELECT rowid FROM " + index + " WHERE " + index + " MATCH ?)";
            String phrase = "\"" + q.replace("\"", "\"\"") + "\"";
            try (var statement = prepare(conn, "SELECT 1" + from + fts + " LIMIT 1", List.of(phrase), false);
                 var ignored = statement.executeQuery()) {
                ignored.next();
                return new Selection(from + fts, List.of(phrase));
            } catch (SQLException indexUnavailable) {
                // Mirror the workbench fallback for historical batches with unavailable FTS indexes.
            }
        }
        return appendLike(from, feed.sqliteSearch(), q);
    }

    private void writeEdr(Connection conn, UUID batch, String q, Workbook workbook) throws SQLException, IOException {
        List<EdrTable> definitions = new ArrayList<>();
        if (batch != null) {
            try (var statement = prepare(conn, """
                    SELECT table_name, columns::text FROM ev_edr_tables WHERE batch_id=? ORDER BY table_name
                    """, List.of(batch), false); var plans = statement.executeQuery()) {
                while (plans.next()) {
                    JsonNode columns = json.readTree(plans.getString(2));
                    if (!columns.isArray()) throw new IOException("Invalid EDR columns");
                    List<String> names = new ArrayList<>();
                    for (JsonNode column : columns) {
                        if (!column.isTextual()) throw new IOException("Invalid EDR column");
                        names.add(column.textValue());
                    }
                    definitions.add(new EdrTable(plans.getString(1), List.copyOf(names)));
                }
            }
        } else {
            try (var statement = conn.createStatement(); var tables = statement.executeQuery("""
                    SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name
                    """)) {
                while (tables.next()) definitions.add(new EdrTable(tables.getString(1), List.of()));
            }
        }
        if (definitions.isEmpty()) {
            workbook.start("EDR", List.of(), 0);
            workbook.end();
        }
        for (EdrTable table : definitions) {
            if (batch != null) writePublishedEdr(conn, batch, q, workbook, table);
            else writeLegacyEdr(conn, q, workbook, table.name());
        }
    }

    private void writePublishedEdr(Connection conn, UUID batch, String q, Workbook workbook, EdrTable table)
            throws SQLException, IOException {
        String filter = q.isEmpty() ? "" : " AND vals_text" + ILIKE;
        Selection selection = new Selection(" FROM ev_edr_rows WHERE batch_id=? AND table_name=?" + filter,
                q.isEmpty() ? List.of(batch, table.name()) : List.of(batch, table.name(), QueryPredicates.literalPattern(q)));
        long matching = count(conn, selection);
        long exported = 0;
        try (var statement = prepare(conn, "SELECT row::text" + selection.from() + " ORDER BY id DESC",
                selection.bindings(), true); var rows = statement.executeQuery()) {
            workbook.start(table.name(), table.columns(), matching);
            while (rows.next()) {
                JsonNode values = json.readTree(rows.getString(1));
                if (!values.isObject()) throw new IOException("Invalid EDR row");
                workbook.row(index -> decodeEdr(values.get(table.columns().get(index - 1))));
                exported++;
            }
            workbook.end();
        }
        verifyCount(matching, exported);
    }

    private void writeLegacyEdr(Connection conn, String q, Workbook workbook, String table)
            throws SQLException, IOException {
        List<String> columns = new ArrayList<>();
        try (var statement = prepare(conn, "SELECT name FROM pragma_table_info(?) ORDER BY cid", List.of(table), false);
             var fields = statement.executeQuery()) {
            while (fields.next()) columns.add(fields.getString(1));
        }
        if (columns.isEmpty()) throw new IOException("Unable to read legacy EDR columns");
        List<String> headers = columns.stream().filter(name -> !"id".equals(name)).toList();
        List<String> fields = headers.stream().map(ExcelExport::quote).toList();
        String from = " FROM " + quote(table);
        Selection selection = q.isEmpty() ? new Selection(from, List.of()) : appendLike(from,
                fields.stream().map(name -> "CAST(" + name + " AS TEXT)").toList(), q);
        String order = stableLegacyOrder(conn, table, columns);
        String select = "SELECT " + (fields.isEmpty() ? "1" : String.join(",", fields)) + selection.from() + order;
        stream(conn, workbook, table, headers, selection, select, false, ResultSet::getObject);
    }

    private static String stableLegacyOrder(Connection conn, String table, List<String> columns) throws SQLException {
        for (String alias : List.of("_rowid_", "rowid", "oid")) {
            if (columns.stream().anyMatch(alias::equalsIgnoreCase)) continue;
            try (var statement = conn.createStatement();
                 var ignored = statement.executeQuery("SELECT " + alias + " FROM " + quote(table) + " LIMIT 0")) {
                return " ORDER BY " + alias + " DESC";
            } catch (SQLException unavailable) {
                // A WITHOUT ROWID table has a declared primary key instead.
                break;
            }
        }
        List<String> keys = new ArrayList<>();
        try (var statement = prepare(conn, """
                SELECT name FROM pragma_table_info(?) WHERE pk>0 ORDER BY pk
                """, List.of(table), false); var primary = statement.executeQuery()) {
            while (primary.next()) keys.add(quote(primary.getString(1)));
        }
        if (keys.isEmpty()) keys = columns.stream().map(ExcelExport::quote).toList();
        return " ORDER BY " + String.join(",", keys);
    }

    private static Object decodeEdr(JsonNode value) throws IOException {
        if (value == null || value.isNull()) return null;
        if (value.isTextual()) return value.textValue();
        if (value.isIntegralNumber()) return value.bigIntegerValue();
        if (value.isFloatingPointNumber()) return value.decimalValue();
        if (value.isBoolean()) return value.booleanValue();
        JsonNode bytes = value.path("bytes");
        if (!value.isObject() || value.size() != 2 || !value.path("type").asText().equals("blob") || !bytes.isArray()) {
            throw new IOException("Invalid EDR cell type");
        }
        byte[] raw = new byte[bytes.size()];
        for (int i = 0; i < raw.length; i++) {
            JsonNode item = bytes.get(i);
            if (!item.isIntegralNumber() || !item.canConvertToInt() || item.intValue() < 0 || item.intValue() > 255) {
                throw new IOException("Invalid EDR BLOB byte");
            }
            raw[i] = (byte) item.intValue();
        }
        return raw;
    }

    private static Selection appendLike(String from, List<String> columns, String query) {
        if (columns.isEmpty()) return new Selection(from + " WHERE 1=0", List.of());
        List<String> tests = columns.stream().map(column -> column + LIKE).toList();
        String pattern = QueryPredicates.literalPattern(query);
        return new Selection(from + " WHERE (" + String.join(" OR ", tests) + ")",
                java.util.Collections.nCopies(tests.size(), pattern));
    }

    private static boolean tableExists(Connection conn, String table) throws SQLException {
        try (var statement = prepare(conn, """
                SELECT 1 FROM sqlite_master WHERE type='table' AND name=? COLLATE NOCASE
                """, List.of(table), false); var rows = statement.executeQuery()) {
            return rows.next();
        }
    }

    private static String quote(String identifier) {
        return "\"" + identifier.replace("\"", "\"\"") + "\"";
    }

    private static PreparedStatement prepare(Connection conn, String sql, List<Object> values, boolean postgres)
            throws SQLException {
        var statement = conn.prepareStatement(sql);
        try {
            if (postgres) statement.setFetchSize(1024);
            for (int i = 0; i < values.size(); i++) statement.setObject(i + 1, values.get(i));
            return statement;
        } catch (SQLException error) {
            statement.close();
            throw error;
        }
    }

    @FunctionalInterface
    private interface CellReader {
        Object read(ResultSet row, int column) throws SQLException, IOException;
    }
    @FunctionalInterface
    interface Cells {
        Object read(int column) throws SQLException, IOException;
    }

    private static void stream(Connection conn, Workbook workbook, String label, List<String> headers,
                               Selection selection, String select, boolean pg, CellReader reader)
            throws SQLException, IOException {
        long matching = count(conn, selection);
        long exported = 0;
        try (var statement = prepare(conn, select, selection.bindings(), pg); var rows = statement.executeQuery()) {
            workbook.start(label, headers, matching);
            while (rows.next()) {
                workbook.row(index -> reader.read(rows, index));
                exported++;
            }
            workbook.end();
        }
        verifyCount(matching, exported);
    }

    private static long count(Connection conn, Selection selection) throws SQLException, IOException {
        try (var statement = prepare(conn, "SELECT count(*)" + selection.from(), selection.bindings(), false);
             var count = statement.executeQuery()) {
            if (!count.next()) throw new IOException("Excel export row count unavailable");
            return count.getLong(1);
        }
    }

    private static void verifyCount(long matching, long exported) throws IOException {
        if (matching != exported) throw new IOException("Excel export row count mismatch");
    }

    static final class Workbook implements AutoCloseable {
        private static final String SHEET_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        private static final String REL_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
        private static final String PACKAGE_REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships";
        private static final String SHEET_CONTENT = "application/vnd.openxmlformats-officedocument.spreadsheetml.";
        private final ZipOutputStream zip;
        private final BufferedWriter xml;
        private final List<Sheet> sheets = new ArrayList<>();
        private final Set<String> usedNames = new HashSet<>();
        private final int limit;
        private String base;
        private List<String> headers;
        private String[] letters;
        private int part;
        private int rows;
        private String current;
        private long matching;

        Workbook(OutputStream target, int limit) {
            this.zip = new ZipOutputStream(target, StandardCharsets.UTF_8);
            this.xml = new BufferedWriter(new OutputStreamWriter(zip, StandardCharsets.UTF_8), 64 * 1024);
            this.limit = limit;
        }

        void start(String label, List<String> columns, long matching) throws IOException, SQLException {
            if (current != null) throw new IllegalStateException("Sheet already open");
            if (columns.size() > MAX_COLUMNS) throw new IOException("Excel column limit exceeded");
            this.base = label;
            this.headers = columns;
            this.letters = new String[columns.size()];
            for (int i = 0; i < letters.length; i++) letters[i] = columnName(i + 1);
            this.part = 0;
            this.matching = matching;
            part();
        }

        private void part() throws SQLException, IOException {
            this.rows = 0;
            this.current = uniqueName(base, ++part);
            open("xl/worksheets/sheet" + (sheets.size() + 1) + ".xml");
            xml.write("<worksheet xmlns=\"" + SHEET_NS + "\">");
            long partRows = Math.min(limit, Math.max(0, matching - ((long) part - 1) * limit));
            String lastColumn = letters.length == 0 ? "A" : letters[letters.length - 1];
            xml.write("<dimension ref=\"A1:" + lastColumn + (partRows + 1) + "\"/>");
            xml.write("<sheetData>");
            row(1, headers::get, true);
        }

        void row(Cells values) throws IOException, SQLException {
            if (rows == limit) {
                end();
                part();
            }
            row(rows + 2, index -> values.read(index + 1), false);
            rows++;
        }

        private void row(int number, Cells values, boolean headings) throws IOException, SQLException {
            xml.write("<row r=\"");
            xml.write(Integer.toString(number));
            xml.write("\">");
            boolean any = false;
            for (int i = 0; i < letters.length; i++) {
                Object value = values.read(i);
                if (value == null) continue;
                any = true;
                cell(letters[i] + number, value, headings);
            }
            if (!any) xml.write("<c r=\"A" + number + "\"/>");
            xml.write("</row>");
        }

        private void cell(String address, Object value, boolean heading) throws IOException {
            xml.write("<c r=\"");
            xml.write(address);
            if (value instanceof Boolean flag) {
                xml.write("\" t=\"b\"><v>");
                xml.write(flag ? "1" : "0");
                xml.write("</v></c>");
                return;
            }
            if (value instanceof Number number) {
                String representation = number.toString();
                BigDecimal decimal;
                try {
                    decimal = new BigDecimal(representation).stripTrailingZeros();
                } catch (NumberFormatException special) {
                    inline(representation, 3);
                    return;
                }
                if (decimal.precision() <= 15 && excelNumeric(decimal) && !representation.equals("-0.0")) {
                    xml.write("\"><v>");
                    xml.write(representation);
                    xml.write("</v></c>");
                } else {
                    inline(representation, 3);
                }
                return;
            }
            if (value instanceof byte[] blob) {
                if (7L + 4L * ((blob.length + 2L) / 3) > MAX_CELL) {
                    throw new IOException("Excel cell length limit exceeded");
                }
                inline("base64:" + Base64.getEncoder().encodeToString(blob), 2);
                return;
            }
            if (!(value instanceof String text)) throw new IOException("Unsupported Excel cell type");
            inline(text, heading ? 1 : 0);
        }

        private static boolean excelNumeric(BigDecimal value) {
            long exponent = (long) value.precision() - value.scale() - 1;
            return value.signum() == 0 || (exponent > -308 && exponent < 308);
        }

        private void inline(String text, int style) throws IOException {
            if (text.length() > MAX_CELL) throw new IOException("Excel cell length limit exceeded");
            xml.write("\" t=\"inlineStr\"");
            if (style != 0) xml.write(" s=\"" + style + "\"");
            xml.write("><is><t xml:space=\"preserve\">");
            escape(text);
            xml.write("</t></is></c>");
        }

        void end() throws IOException {
            if (current == null) throw new IllegalStateException("No sheet open");
            xml.write("</sheetData></worksheet>");
            endEntry();
            sheets.add(new Sheet(current, rows, rows));
            current = null;
        }

        Result finish() throws IOException {
            if (current != null || sheets.isEmpty()) throw new IllegalStateException("Incomplete workbook");
            open("[Content_Types].xml");
            xml.write("<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">"
                    + "<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>"
                    + "<Default Extension=\"xml\" ContentType=\"application/xml\"/>"
                    + "<Override PartName=\"/xl/workbook.xml\" ContentType=\"" + SHEET_CONTENT + "sheet.main+xml\"/>"
                    + "<Override PartName=\"/xl/styles.xml\" ContentType=\"" + SHEET_CONTENT + "styles+xml\"/>");
            for (int i = 1; i <= sheets.size(); i++) {
                xml.write("<Override PartName=\"/xl/worksheets/sheet" + i
                        + ".xml\" ContentType=\"" + SHEET_CONTENT + "worksheet+xml\"/>");
            }
            xml.write("</Types>");
            endEntry();

            open("_rels/.rels");
            xml.write("<Relationships xmlns=\"" + PACKAGE_REL_NS + "\">"
                    + "<Relationship Id=\"rId1\" Type=\"" + REL_NS + "/officeDocument\" Target=\"xl/workbook.xml\"/>"
                    + "</Relationships>");
            endEntry();

            open("xl/workbook.xml");
            xml.write("<workbook xmlns=\"" + SHEET_NS + "\" xmlns:r=\"" + REL_NS + "\"><sheets>");
            for (int i = 0; i < sheets.size(); i++) {
                xml.write("<sheet name=\"");
                escape(sheets.get(i).name());
                xml.write("\" sheetId=\"" + (i + 1) + "\" r:id=\"rId" + (i + 1) + "\"/>");
            }
            xml.write("</sheets></workbook>");
            endEntry();

            open("xl/_rels/workbook.xml.rels");
            xml.write("<Relationships xmlns=\"" + PACKAGE_REL_NS + "\">");
            for (int i = 1; i <= sheets.size(); i++) {
                xml.write("<Relationship Id=\"rId" + i + "\" Type=\"" + REL_NS
                        + "/worksheet\" Target=\"worksheets/sheet" + i + ".xml\"/>");
            }
            xml.write("<Relationship Id=\"rId" + (sheets.size() + 1) + "\" Type=\"" + REL_NS
                    + "/styles\" Target=\"styles.xml\"/></Relationships>");
            endEntry();

            styles();
            long exported = sheets.stream().mapToLong(Sheet::exported).sum();
            return new Result(exported, exported, List.copyOf(sheets));
        }

        private void styles() throws IOException {
            open("xl/styles.xml");
            xml.write("""
                    <styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
                    <fonts count="2"><font><sz val="11"/><name val="Calibri"/></font>
                    <font><b/><sz val="11"/><name val="Calibri"/></font></fonts>
                    <fills count="2"><fill><patternFill patternType="none"/></fill>
                    <fill><patternFill patternType="gray125"/></fill></fills>
                    <borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>
                    <cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>
                    <cellXfs count="4">
                    <xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>
                    <xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/>
                    <xf numFmtId="49" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"
                    applyAlignment="1"><alignment horizontal="right"/></xf>
                    <xf numFmtId="49" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/>
                    </cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>
                    </styleSheet>
                    """);
            endEntry();
        }

        private String uniqueName(String raw, int currentPart) {
            String safe = raw.replaceAll("[\\[\\]:*?/\\\\\\x00-\\x1f]", "_").strip().replaceAll("^'+|'+$", "");
            if (safe.isBlank() || "history".equalsIgnoreCase(safe)) safe = "工作表";
            int number = currentPart;
            while (true) {
                String suffix = number == 1 ? "" : " (" + number + ")";
                int size = Math.min(safe.length(), 31 - suffix.length());
                if (size > 0 && Character.isHighSurrogate(safe.charAt(size - 1))) size--;
                String stem = safe.substring(0, size);
                if (suffix.isEmpty() && stem.endsWith("'")) stem = stem.substring(0, stem.length() - 1) + "_";
                String label = stem + suffix;
                if (usedNames.add(label.toLowerCase(Locale.ROOT))) return label;
                number++;
            }
        }

        private static String columnName(int oneBased) {
            var name = new StringBuilder();
            while (oneBased > 0) {
                oneBased--;
                name.append((char) ('A' + oneBased % 26));
                oneBased /= 26;
            }
            return name.reverse().toString();
        }

        private void open(String path) throws IOException {
            zip.putNextEntry(new ZipEntry(path));
            xml.write("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>");
        }

        private void endEntry() throws IOException {
            xml.flush();
            zip.closeEntry();
        }

        private void escape(String value) throws IOException {
            for (int i = 0; i < value.length(); i++) {
                char symbol = value.charAt(i);
                switch (symbol) {
                    case '&' -> xml.write("&amp;");
                    case '<' -> xml.write("&lt;");
                    case '>' -> xml.write("&gt;");
                    case '"' -> xml.write("&quot;");
                    case '\'' -> xml.write("&apos;");
                    case '\r' -> xml.write("&#13;");
                    default -> {
                        if (symbol == '_' && escapedToken(value, i)) xml.write("_x005F_");
                        else if (symbol == 0xfffe || symbol == 0xffff || (symbol < ' ' && symbol != '\n' && symbol != '\t')) {
                            xml.write(String.format(Locale.ROOT, "_x%04X_", (int) symbol));
                        } else if (Character.isHighSurrogate(symbol)) {
                            if (i + 1 >= value.length() || !Character.isLowSurrogate(value.charAt(i + 1))) {
                                throw new IOException("Invalid Unicode in Excel cell");
                            }
                            xml.write(symbol);
                            xml.write(value.charAt(++i));
                        } else if (Character.isLowSurrogate(symbol)) {
                            throw new IOException("Invalid Unicode in Excel cell");
                        } else {
                            xml.write(symbol);
                        }
                    }
                }
            }
        }

        private static boolean escapedToken(String value, int at) {
            if (at + 6 >= value.length() || value.charAt(at + 1) != 'x' || value.charAt(at + 6) != '_') return false;
            for (int i = at + 2; i < at + 6; i++) if (Character.digit(value.charAt(i), 16) < 0) return false;
            return true;
        }

        @Override
        public void close() throws IOException {
            zip.close();
        }
    }
}
