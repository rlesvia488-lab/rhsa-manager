package com.rhsa.manager.ingest;

import org.apache.commons.csv.CSVFormat;
import org.apache.commons.csv.CSVParser;
import org.apache.commons.csv.CSVRecord;
import org.apache.poi.hssf.usermodel.HSSFWorkbook;
import org.apache.poi.openxml4j.exceptions.OpenXML4JException;
import org.apache.poi.openxml4j.opc.OPCPackage;
import org.apache.poi.ss.usermodel.*;
import org.apache.poi.ss.util.CellReference;
import org.apache.poi.util.XMLHelper;
import org.apache.poi.xssf.eventusermodel.ReadOnlySharedStringsTable;
import org.apache.poi.xssf.eventusermodel.XSSFReader;
import org.apache.poi.xssf.eventusermodel.XSSFSheetXMLHandler;
import org.apache.poi.xssf.usermodel.XSSFComment;
import org.xml.sax.InputSource;
import org.xml.sax.SAXException;
import org.xml.sax.XMLReader;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.StringReader;
import java.time.format.DateTimeFormatter;
import java.util.*;

/** Turns a CSV or Excel file into plain rows of text. Excel is read as a stream, so big exports do not fill the memory. */
final class Tables {
    private static final DateTimeFormatter ISO = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private Tables() {}

    record Table(String name, List<List<String>> rows) {}

    static boolean isExcel(byte[] b) { return isXlsx(b) || isXls(b); }
    private static boolean isXlsx(byte[] b) { return b.length > 4 && b[0] == 'P' && b[1] == 'K'; }
    private static boolean isXls(byte[] b) { return b.length > 4 && (b[0] & 0xff) == 0xD0 && (b[1] & 0xff) == 0xCF; }

    static List<Table> read(byte[] bytes) throws IOException, QualysCsvParser.ParseException {
        try {
            if (isXlsx(bytes)) return xlsx(bytes);
            if (isXls(bytes)) return xls(bytes);
        } catch (IOException e) {
            throw e;
        } catch (Exception e) {
            throw new QualysCsvParser.ParseException("The Excel file could not be read (" + e.getMessage()
                    + "). A password-protected file has to be saved without its password first.");
        }
        return List.of(new Table("", csv(ImportService.decode(bytes))));
    }

    /** Lines before the header can hold stray quotes, so parsing starts at the header line when one is found. */
    static List<List<String>> csv(String content) throws IOException, QualysCsvParser.ParseException {
        if (content.startsWith("\uFEFF")) content = content.substring(1);
        int start = 0, offset = 0;
        char sep = ',';
        for (int i = 0; i < 200 && offset < content.length(); i++) {
            int nl = content.indexOf('\n', offset);
            String line = nl < 0 ? content.substring(offset) : content.substring(offset, nl);
            char s = separator(line);
            try (CSVParser p = CSVParser.parse(new StringReader(line), CSVFormat.DEFAULT.builder().setDelimiter(s).build())) {
                List<CSVRecord> r = p.getRecords();
                if (!r.isEmpty() && QualysCsvParser.isHeader(r.get(0).toList())) { start = offset; sep = s; break; }
            } catch (IllegalStateException | java.io.UncheckedIOException ignored) { }
            if (nl < 0) break;
            offset = nl + 1;
        }
        List<List<String>> out = new ArrayList<>();
        CSVFormat fmt = CSVFormat.DEFAULT.builder().setDelimiter(sep).setIgnoreEmptyLines(true).setTrim(true).build();
        try (CSVParser p = CSVParser.parse(new StringReader(content.substring(start)), fmt)) {
            for (CSVRecord r : p) out.add(r.toList());
        } catch (IllegalStateException | java.io.UncheckedIOException e) {
            throw new QualysCsvParser.ParseException("CSV is malformed: " + e.getMessage());
        }
        return out;
    }

    /** Excel in many countries writes ; instead of , */
    private static char separator(String line) {
        long c = line.chars().filter(x -> x == ',').count(), s = line.chars().filter(x -> x == ';').count(), t = line.chars().filter(x -> x == '\t').count();
        return s > c && s >= t ? ';' : t > c ? '\t' : ',';
    }

    private static List<Table> xlsx(byte[] bytes) throws IOException, OpenXML4JException, SAXException, javax.xml.parsers.ParserConfigurationException {
        List<Table> out = new ArrayList<>();
        DataFormatter dates = new DataFormatter(Locale.ROOT) {
            @Override public String formatRawCellContents(double v, int index, String format, boolean use1904) {
                if (DateUtil.isADateFormat(index, format) && DateUtil.isValidExcelDate(v)) return DateUtil.getLocalDateTime(v, use1904).format(ISO);
                return super.formatRawCellContents(v, index, format, use1904);
            }
        };
        try (OPCPackage pkg = OPCPackage.open(new ByteArrayInputStream(bytes))) {
            ReadOnlySharedStringsTable strings = new ReadOnlySharedStringsTable(pkg);
            XSSFReader reader = new XSSFReader(pkg);
            XSSFReader.SheetIterator it = (XSSFReader.SheetIterator) reader.getSheetsData();
            while (it.hasNext()) {
                try (InputStream sheet = it.next()) {
                    List<List<String>> rows = new ArrayList<>();
                    XMLReader xml = XMLHelper.newXMLReader();
                    xml.setContentHandler(new XSSFSheetXMLHandler(reader.getStylesTable(), strings, new XSSFSheetXMLHandler.SheetContentsHandler() {
                        private List<String> row;
                        @Override public void startRow(int n) { row = new ArrayList<>(); }
                        @Override public void endRow(int n) { rows.add(row); }
                        @Override public void cell(String ref, String value, XSSFComment comment) {
                            int col = ref == null ? row.size() : new CellReference(ref).getCol();
                            while (row.size() < col) row.add(null);
                            row.add(value);
                        }
                    }, dates, false));
                    xml.parse(new InputSource(sheet));
                    out.add(new Table(it.getSheetName(), rows));
                }
            }
        }
        return out;
    }

    private static List<Table> xls(byte[] bytes) throws IOException {
        List<Table> out = new ArrayList<>();
        DataFormatter f = new DataFormatter(Locale.ROOT);
        try (HSSFWorkbook wb = new HSSFWorkbook(new ByteArrayInputStream(bytes))) {
            for (Sheet s : wb) {
                List<List<String>> rows = new ArrayList<>();
                for (Row r : s) {
                    List<String> row = new ArrayList<>();
                    for (int i = 0; i < r.getLastCellNum(); i++) {
                        Cell c = r.getCell(i);
                        boolean date = c != null && c.getCellType() == CellType.NUMERIC && DateUtil.isCellDateFormatted(c);
                        row.add(c == null ? null : date ? c.getLocalDateTimeCellValue().format(ISO) : f.formatCellValue(c));
                    }
                    rows.add(row);
                }
                out.add(new Table(s.getSheetName(), rows));
            }
        }
        return out;
    }
}
