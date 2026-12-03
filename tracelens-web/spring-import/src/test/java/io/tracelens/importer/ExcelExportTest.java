package io.tracelens.importer;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.DriverManager;
import java.time.ZoneOffset;
import java.util.List;
import java.util.zip.ZipFile;
import java.util.zip.ZipInputStream;
import javax.xml.parsers.DocumentBuilderFactory;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

class ExcelExportTest {
    @TempDir Path folder;
    private final ExcelExport exporter = new ExcelExport(null, new ObjectMapper());

    @Test
    void edrPreservesSchemaAndTypedCellsAndLimitsFailureToScratch() throws Exception {
        Path database = folder.resolve("edr.db");
        String longText = "留".repeat(30_000);
        try (var connection = DriverManager.getConnection("jdbc:sqlite:" + database);
             var schema = connection.createStatement()) {
            schema.execute("CREATE TABLE z_empty(id INTEGER PRIMARY KEY,b TEXT,a INT)");
            schema.execute("CREATE TABLE active(id INTEGER PRIMARY KEY,z TEXT,a TEXT,num INTEGER,blob BLOB,numeric_value REAL)");
            try (var insert = connection.prepareStatement("INSERT INTO active VALUES (?,?,?,?,?,?)")) {
                insert.setLong(1, 1L);
                insert.setString(2, longText);
                insert.setString(3, null);
                insert.setLong(4, 42L);
                insert.setBytes(5, new byte[]{0, (byte) 255});
                insert.setDouble(6, 2.5);
                insert.executeUpdate();
                insert.setLong(1, 2L);
                insert.setString(2, "=SUM(1,2)\r\n标记 %_ &");
                insert.setString(3, "");
                insert.setLong(4, Long.MAX_VALUE);
                insert.setBytes(5, new byte[]{0, (byte) 255});
                insert.setDouble(6, 2.5);
                insert.executeUpdate();
            }
        }
        byte[] source = Files.readAllBytes(database);
        Path file = folder.resolve("edr.xlsx");
        var result = exporter.write("edr", null, database, "", file);
        assertEquals(2, result.matching());
        assertEquals(2, result.exported());
        assertEquals(List.of(new ExcelExport.Sheet("active", 2, 2),
                new ExcelExport.Sheet("z_empty", 0, 0)), result.sheets());
        try (var zip = new ZipFile(file.toFile())) {
            Document data = sheet(zip, 1);
            assertEquals(List.of("z", "a", "num", "blob", "numeric_value"),
                    List.of("A1", "B1", "C1", "D1", "E1").stream().map(c -> cell(data, c).getTextContent()).toList());
            assertEquals("=SUM(1,2)\r\n标记 %_ &", cell(data, "A2").getTextContent());
            assertEquals("inlineStr", cell(data, "A2").getAttribute("t"));
            assertEquals("inlineStr", cell(data, "B2").getAttribute("t"));
            assertEquals("", cell(data, "B2").getTextContent());
            assertNull(cell(data, "B3"));
            assertEquals("9223372036854775807", cell(data, "C2").getTextContent());
            assertEquals("3", cell(data, "C2").getAttribute("s"));
            assertEquals("base64:AP8=", cell(data, "D2").getTextContent());
            assertEquals("2", cell(data, "D2").getAttribute("s"));
            assertEquals("2.5", cell(data, "E2").getTextContent());
            assertEquals(0, data.getElementsByTagName("f").getLength());
            assertEquals(longText, cell(data, "A3").getTextContent());
            assertEquals("b", cell(sheet(zip, 2), "A1").getTextContent());
            assertEquals("a", cell(sheet(zip, 2), "B1").getTextContent());
            assertNull(cell(sheet(zip, 2), "A2"));
        }
        Path literal = folder.resolve("literal.xlsx");
        assertEquals(1, exporter.write("edr", null, database, "%_", literal).matching());
        assertArrayEquals(source, Files.readAllBytes(database));

        byte[] existing = Files.readAllBytes(file);
        assertThrows(java.nio.file.FileAlreadyExistsException.class,
                () -> exporter.write("edr", null, database, "", file));
        assertArrayEquals(existing, Files.readAllBytes(file));
        try (var connection = DriverManager.getConnection("jdbc:sqlite:" + database);
             var insert = connection.prepareStatement("INSERT INTO active (id,z) VALUES (3,?)")) {
            insert.setString(1, "x".repeat(32_768));
            insert.executeUpdate();
        }
        Path tooLong = folder.resolve("too-long.xlsx");
        IOException error = assertThrows(IOException.class,
                () -> exporter.write("edr", null, database, "", tooLong));
        assertTrue(error.getMessage().contains("cell length"));
        assertFalse(Files.exists(tooLong));
        try (var files = Files.list(folder)) {
            assertFalse(files.anyMatch(path -> path.getFileName().toString().endsWith(".part")));
        }
    }

    @Test
    void legacyMiddlewareAppliesLiteralFilterToBothStreamsWithFixedHeaders() throws Exception {
        Path database = folder.resolve("log.db");
        try (var connection = DriverManager.getConnection("jdbc:sqlite:" + database);
             var rows = connection.createStatement()) {
            rows.execute("""
                    CREATE TABLE MiddlewareAccessLog(id INTEGER PRIMARY KEY,时间 INTEGER,源IP TEXT,源端口 INTEGER,
                    方法 TEXT,URI BLOB,状态码 INTEGER,请求大小 INTEGER,响应大小 INTEGER,Refer BLOB,
                    UserAgent BLOB,中间件类型 TEXT)
                    """);
            rows.execute("""
                    CREATE TABLE MiddlewareErrorEvent(id INTEGER PRIMARY KEY,file TEXT,line_no INTEGER,
                    kind TEXT,ip TEXT,content TEXT)
                    """);
            rows.execute("INSERT INTO MiddlewareAccessLog(id,时间,URI) VALUES(1,5,X'252F5F'),(2,3,'plain')");
            rows.execute("INSERT INTO MiddlewareErrorEvent(id,file,line_no,content) VALUES(1,'e',19,'%/_'),(2,'e',20,'plain')");
        }
        Path file = folder.resolve("logs.xlsx");
        var result = exporter.write("middleware", null, database, "%/_", file);
        assertEquals(List.of(new ExcelExport.Sheet("中间件访问日志", 1, 1),
                new ExcelExport.Sheet("中间件错误日志", 1, 1)), result.sheets());
        try (var zip = new ZipFile(file.toFile())) {
            Document access = sheet(zip, 1);
            assertEquals("中间件类型", cell(access, "K1").getTextContent());
            assertEquals("%/_", cell(access, "E2").getTextContent());
            Document errors = sheet(zip, 2);
            assertEquals("内容", cell(errors, "E1").getTextContent());
            assertNull(cell(errors, "F1"));
            assertEquals("19", cell(errors, "B2").getTextContent());
        }
    }

    @Test
    void eventTimeColumnFormatsValidEpochAndMarksUndated() throws Exception {
        assertEquals("2023-11-14 22:13:20", ExcelExport.formatExcelTime(1700000000L, ZoneOffset.UTC));
        assertEquals("未知时间", ExcelExport.formatExcelTime(0L, ZoneOffset.UTC));
        assertEquals("未知时间", ExcelExport.formatExcelTime(-5L, ZoneOffset.UTC));
        assertEquals("未知时间", ExcelExport.formatExcelTime(null, ZoneOffset.UTC));
        assertEquals("未知时间", ExcelExport.formatExcelTime("0", ZoneOffset.UTC));
        assertEquals("2026-05-01 12:00:00", ExcelExport.formatExcelTime("2026-05-01 12:00:00", ZoneOffset.UTC));

        Path database = folder.resolve("win.db");
        try (var connection = DriverManager.getConnection("jdbc:sqlite:" + database);
             var rows = connection.createStatement()) {
            rows.execute("""
                    CREATE TABLE windows_event(id INTEGER PRIMARY KEY,time INTEGER,source_file TEXT,
                    event_id INTEGER,summary TEXT,user TEXT,ip TEXT,login_type INTEGER)
                    """);
            rows.execute("INSERT INTO windows_event VALUES (1,1700000000,'Security.evtx',4624,'dated','u','10.0.0.1',3)");
            rows.execute("INSERT INTO windows_event VALUES (2,0,'tlsc:win_console_history',0,'undated','u',NULL,NULL)");
            rows.execute("INSERT INTO windows_event VALUES (3,NULL,'tlsc:sys_autorun',0,'nulltime','u',NULL,NULL)");
        }
        Path file = folder.resolve("windows.xlsx");
        var result = exporter.write("windows", null, database, "", file);
        assertEquals(3, result.exported());
        try (var zip = new ZipFile(file.toFile())) {
            Document sheet = sheet(zip, 1);
            String expected = ExcelExport.formatExcelTime(1700000000L, java.time.ZoneId.systemDefault());
            // 按 time DESC, id DESC 排序：1700000000 在第 2 行，0 在第 3 行，NULL 在第 4 行
            assertEquals(expected, cell(sheet, "A2").getTextContent());
            assertEquals("inlineStr", cell(sheet, "A2").getAttribute("t"));
            assertEquals("未知时间", cell(sheet, "A3").getTextContent());
            assertEquals("未知时间", cell(sheet, "A4").getTextContent());
        }
    }

    @Test
    void streamingWorkbookSplitsAndRepeatsHeaderWithoutDroppingRows() throws Exception {
        var zipBytes = new ByteArrayOutputStream();
        try (var workbook = new ExcelExport.Workbook(zipBytes, 2)) {
            workbook.start("ledger:issue", List.of("id"), 5);
            for (long index = 1; index <= 5; index++) {
                long value = index;
                workbook.row(column -> value);
            }
            workbook.end();
            var result = workbook.finish();
            assertEquals(5, result.matching());
            assertEquals(5, result.exported());
            assertEquals(List.of(2L, 2L, 1L), result.sheets().stream().map(ExcelExport.Sheet::exported).toList());
            assertEquals(List.of("ledger_issue", "ledger_issue (2)", "ledger_issue (3)"),
                    result.sheets().stream().map(ExcelExport.Sheet::name).toList());
        }
        try (var zip = new ZipInputStream(new java.io.ByteArrayInputStream(zipBytes.toByteArray()), StandardCharsets.UTF_8)) {
            for (int number = 1; number <= 3; number++) {
                assertEquals("xl/worksheets/sheet" + number + ".xml", zip.getNextEntry().getName());
                byte[] content = zip.readAllBytes();
                var data = xml(new java.io.ByteArrayInputStream(content));
                assertEquals("id", cell(data, "A1").getTextContent());
                assertEquals(Long.toString(number * 2L - 1), cell(data, "A2").getTextContent());
            }
        }
    }

    @Test
    void actualExporterSplitsAfterTwoHundredThousandRows() throws Exception {
        Path database = folder.resolve("bounded.db");
        try (var connection = DriverManager.getConnection("jdbc:sqlite:" + database);
             var rows = connection.createStatement()) {
            rows.execute("CREATE TABLE values_log(id INTEGER PRIMARY KEY, payload INTEGER)");
            rows.execute("""
                    WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM seq WHERE n<200001)
                    INSERT INTO values_log SELECT n,n FROM seq
                    """);
        }
        Path file = folder.resolve("bounded.xlsx");
        var result = exporter.write("edr", null, database, "", file);
        assertEquals(200_001, result.matching());
        assertEquals(List.of(new ExcelExport.Sheet("values_log", 200_000, 200_000),
                new ExcelExport.Sheet("values_log (2)", 1, 1)), result.sheets());
        try (var zip = new ZipFile(file.toFile())) {
            byte[] leading;
            try (var input = zip.getInputStream(zip.getEntry("xl/worksheets/sheet1.xml"))) {
                leading = input.readNBytes(300);
            }
            assertTrue(new String(leading, StandardCharsets.UTF_8).contains("A1:A200001"));
            assertEquals("payload", cell(sheet(zip, 2), "A1").getTextContent());
            assertEquals("1", cell(sheet(zip, 2), "A2").getTextContent());
        }
    }

    private static Document sheet(ZipFile zip, int index) throws Exception {
        try (var source = zip.getInputStream(zip.getEntry("xl/worksheets/sheet" + index + ".xml"))) {
            return xml(source);
        }
    }

    private static Document xml(java.io.InputStream source) throws Exception {
        var factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        return factory.newDocumentBuilder().parse(source);
    }

    private static Element cell(Document sheet, String location) {
        var cells = sheet.getElementsByTagName("c");
        for (int index = 0; index < cells.getLength(); index++) {
            Element cell = (Element) cells.item(index);
            if (location.equals(cell.getAttribute("r"))) return cell;
        }
        return null;
    }
}
