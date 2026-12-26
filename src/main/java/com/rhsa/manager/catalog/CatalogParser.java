package com.rhsa.manager.catalog;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.rhsa.manager.rpm.Evr;
import com.rhsa.manager.rpm.Requirement;
import org.apache.commons.compress.compressors.bzip2.BZip2CompressorInputStream;

import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamConstants;
import javax.xml.stream.XMLStreamException;
import javax.xml.stream.XMLStreamReader;
import java.io.BufferedInputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.*;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Reads the advisory data Red Hat publishes, so fixes can be checked without internet, Satellite or repo metadata:
 *   rhel-N.oval.xml.bz2 (or unpacked .xml)  RHEL 7, 8, 9
 *   rhsa-YYYY_NNNN.json (CSAF), or a .zip of them  every release including RHEL 10
 */
public class CatalogParser {

    public record Entry(String rhsaId, int major, String title, String severity, List<Requirement> packages) {}

    private static final Pattern EARLIER = Pattern.compile("^(\\S+) is earlier than (\\S+-\\S+)$");
    private static final Pattern MODULE = Pattern.compile("^Module (\\S+:\\S+) is enabled$");
    private static final Pattern RPMMOD = Pattern.compile("(?:^pkg:rpmmod/(?:[^/@]+/)?([^/@]+)@|[?&]rpmmod=([^:&]+):)([^:?&]+)");
    private static final Pattern RHEL = Pattern.compile("Red Hat Enterprise Linux (\\d+) is installed");
    private static final Pattern RHSA = Pattern.compile("RHSA-\\d{4}:\\d{3,6}");
    private static final Pattern DIST = Pattern.compile("el(\\d{1,2})(?!\\d)");
    private static final Pattern NEVRA = Pattern.compile("^(.+)-(\\d+):([^-]+)-([^-]+)\\.([^.]+)$");
    private static final long MAX_UNPACKED = 2L * 1024 * 1024 * 1024;

    private final ObjectMapper json = new ObjectMapper();

    public void parse(String fileName, InputStream raw, Consumer<Entry> sink) throws IOException {
        String n = fileName.toLowerCase(Locale.ROOT);
        try {
            if (n.endsWith(".xml.bz2")) {
                oval(new Capped(new BZip2CompressorInputStream(new BufferedInputStream(raw), true)), sink);
            } else if (n.endsWith(".xml")) {
                oval(new Capped(raw), sink);
            } else if (n.endsWith(".json")) {
                csaf(raw.readAllBytes(), sink);
            } else if (n.endsWith(".zip")) {
                ZipInputStream z = new ZipInputStream(new BufferedInputStream(raw));
                Capped capped = new Capped(z);
                for (ZipEntry e; (e = z.getNextEntry()) != null; ) {
                    if (!e.isDirectory() && e.getName().toLowerCase(Locale.ROOT).endsWith(".json")) csaf(capped.readAllBytes(), sink);
                }
            } else {
                throw new IOException("Unknown file type. Use rhel-N.oval.xml.bz2, a CSAF .json, or a .zip of CSAF files.");
            }
        } catch (XMLStreamException e) {
            throw new IOException("Not a readable OVAL file: " + e.getMessage(), e);
        }
    }

    // ------------------------------------------------------------------ OVAL

    private void oval(InputStream in, Consumer<Entry> sink) throws XMLStreamException {
        XMLInputFactory f = XMLInputFactory.newFactory();
        f.setProperty(XMLInputFactory.SUPPORT_DTD, false);
        f.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false);
        XMLStreamReader r = f.createXMLStreamReader(in);
        boolean inDef = false;
        String id = null, title = null, severity = null;
        Set<Integer> majors = new TreeSet<>();
        Set<String> modules = new TreeSet<>();
        Map<String, Requirement> pkgs = new LinkedHashMap<>();
        while (r.hasNext()) {
            int ev = r.next();
            if (ev == XMLStreamConstants.START_ELEMENT) {
                switch (r.getLocalName()) {
                    case "definition" -> {
                        inDef = "patch".equals(r.getAttributeValue(null, "class"));
                        id = title = severity = null;
                        majors.clear();
                        modules.clear();
                        pkgs = new LinkedHashMap<>();
                    }
                    case "title" -> { if (inDef && title == null) title = r.getElementText(); }
                    case "severity" -> { if (inDef) severity = r.getElementText(); }
                    case "reference" -> {
                        String ref = r.getAttributeValue(null, "ref_id");
                        if (inDef && id == null && ref != null && RHSA.matcher(ref).matches()) id = ref;
                    }
                    case "criterion" -> {
                        String c = r.getAttributeValue(null, "comment");
                        if (inDef && c != null) {
                            Matcher m = EARLIER.matcher(c);
                            if (m.matches()) add(pkgs, m.group(1), Evr.parse(m.group(2)));
                            else if ((m = RHEL.matcher(c)).matches()) majors.add(Integer.parseInt(m.group(1)));
                            else if ((m = MODULE.matcher(c)).matches()) modules.add(m.group(1));
                        }
                    }
                    default -> { }
                }
            } else if (ev == XMLStreamConstants.END_ELEMENT && "definition".equals(r.getLocalName()) && inDef) {
                if (id != null && !pkgs.isEmpty()) {
                    for (int major : majors) sink.accept(new Entry(id, major, title, severity, withModules(pkgs.values(), modules)));
                }
                inDef = false;
            }
        }
    }

    // ------------------------------------------------------------------ CSAF

    private void csaf(byte[] body, Consumer<Entry> sink) throws IOException {
        JsonNode root = json.readTree(body);
        JsonNode doc = root.path("document");
        String id = doc.path("tracking").path("id").asText("");
        if (!RHSA.matcher(id).matches()) return; // RHBA/RHEA or VEX
        Map<Integer, Map<String, Requirement>> byMajor = new TreeMap<>();
        Set<String> modules = new TreeSet<>();
        walk(root.path("product_tree").path("branches"), byMajor, modules);
        String title = doc.path("title").asText("").replaceFirst("^Red Hat Security Advisory: ", "");
        String sev = doc.path("aggregate_severity").path("text").asText(null);
        byMajor.forEach((major, p) -> sink.accept(new Entry(id, major, title, sev, withModules(p.values(), modules))));
    }

    private static void walk(JsonNode branches, Map<Integer, Map<String, Requirement>> byMajor, Set<String> modules) {
        for (JsonNode b : branches) {
            String purl = b.path("product").path("product_identification_helper").path("purl").asText("");
            Matcher mod = RPMMOD.matcher(java.net.URLDecoder.decode(purl.replace("+", "%2B"), java.nio.charset.StandardCharsets.UTF_8));
            if (mod.find()) modules.add((mod.group(1) == null ? mod.group(2) : mod.group(1)) + ":" + mod.group(3));
            if (purl.startsWith("pkg:rpm/")) {
                Matcher m = NEVRA.matcher(b.path("name").asText("").replaceFirst("::.*$", "")); // "nginx-2:1.26.3-2.module+el9.x86_64::nginx:1.26"
                if (m.matches() && !"src".equals(m.group(5))) {
                    Matcher d = DIST.matcher(m.group(4));
                    if (d.find()) {
                        add(byMajor.computeIfAbsent(Integer.parseInt(d.group(1)), k -> new LinkedHashMap<>()), m.group(1),
                                new Evr(Integer.valueOf(m.group(2)), m.group(3), m.group(4)));
                    }
                }
            }
            walk(b.path("branches"), byMajor, modules);
        }
    }

    private static List<Requirement> withModules(Collection<Requirement> l, Set<String> modules) {
        if (modules.isEmpty()) return List.copyOf(l);
        String m = String.join(",", modules);
        return l.stream().map(r -> Requirement.modular(r.fixed()) ? new Requirement(r.name(), r.fixed(), m) : r).toList();
    }

    /** If an advisory lists a package twice (several streams), the lowest fixed version of the two is not enough: keep the highest. */
    private static void add(Map<String, Requirement> m, String name, Evr evr) {
        m.merge(name, new Requirement(name, evr), (a, b) -> Evr.compare(a.fixed(), b.fixed()) >= 0 ? a : b);
    }

    /** Guards against decompression bombs. */
    private static final class Capped extends FilterInputStream {
        private long left = MAX_UNPACKED;
        Capped(InputStream in) { super(in); }
        private int count(int n) throws IOException {
            if (n > 0 && (left -= n) < 0) throw new IOException("File unpacks to more than 2 GB");
            return n;
        }
        @Override public int read() throws IOException { int b = super.read(); if (b >= 0) count(1); return b; }
        @Override public int read(byte[] b, int o, int l) throws IOException { return count(super.read(b, o, l)); }
    }
}
