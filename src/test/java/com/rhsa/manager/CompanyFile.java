package com.rhsa.manager;

import org.apache.poi.ss.usermodel.*;
import org.apache.poi.xssf.usermodel.XSSFWorkbook;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;

/** Builds weekly files with exactly the columns and quirks of the team's real export. All names and addresses are made up. */
public class CompanyFile {
    public static final List<String> HEADER = List.of(("Remediation performal\tTRI\tENV\tAppli\tStatut de Décom\tIFA\tPublished Date\tFirst Detected\tLast Detected\tDetection AGE\t"
            + "Jours restants\tPatch\tQID\tTitle\tSeverity\tKB Severity\tType Detected\tProtocol\tPort\tStatus\tAsset Id\tAsset Name\tunique_id\tPA\tTicket\tNEW\tAsset IPV4\tAsset IPV6\t"
            + "Solution\tAsset Tags\tDisabled\tIgnored\tQDS\tQDS Severity\tPatch Released\tCategory\tRTI\tOperating System\tLast Fixed\tLast Reopened\tTimes Detected\tThreat\tVuln Patchable\t"
            + "Asset Critical Score\tTruRisk Score\tVulnerability Tags\tResults\tNew_OS\tNew Title\tType Vul\tMITRE ATT&CK TACTIC ID\tMITRE ATT&CK TACTIC NAME\tMITRE ATT&CK TECHNIQUE ID\t"
            + "MITRE ATT&CK TECHNIQUE NAME\ttoday\tcategorie New /pas New\tSLA/OVERDUE\tDeep Scan Result\tOLD\tVul_Age_IFA\tExtra : SLA/OVERDUE\tExtra : sup").split("\t"));
    static final DateTimeFormatter US = DateTimeFormatter.ofPattern("M/d/yyyy H:mm");
    private final List<Map<String, Object>> rows = new ArrayList<>();
    private final LocalDateTime today;

    public CompanyFile(LocalDateTime today) { this.today = today; }

    /** results: "name installed.x86_64 required" per line, written with doubled underscores like the real file */
    public CompanyFile add(String ip, String name, String tri, String env, String qid, String rhsa, String what, LocalDateTime first, LocalDateTime last, String results, Object... more) {
        Map<String, Object> m = new HashMap<>();
        m.put("Remediation performal", "TEAM LINUX"); m.put("TRI", tri); m.put("ENV", env); m.put("Appli", "Demo-Application-" + tri); m.put("Statut de Décom", "Pas de décom Planifié");
        m.put("IFA", "No"); m.put("Published Date", first.minusDays(1)); m.put("First Detected", first); m.put("Last Detected", last);
        long age = java.time.Duration.between(first, today).toDays();
        m.put("Detection AGE", age); m.put("Jours restants", 30 - age); m.put("Patch", "TEAM"); m.put("QID", Integer.parseInt(qid));
        m.put("Title", "Red Hat Update for " + what + " (" + rhsa + ")"); m.put("Severity", 4); m.put("KB Severity", 4); m.put("Type Detected", "Confirmed"); m.put("Protocol", "'-");
        m.put("Port", 0); m.put("Status", "ACTIVE"); String asset = String.valueOf(200000000 + Math.abs(ip.hashCode() % 90000000));
        m.put("Asset Id", Integer.parseInt(asset)); m.put("Asset Name", name); m.put("unique_id", asset + "_" + qid); m.put("PA", "Not Defined"); m.put("Ticket", "No"); m.put("NEW", "No");
        m.put("Asset IPV4", ip); m.put("Asset IPV6", "fe80:0:0:0:250:56ff:fe00:1"); m.put("Solution", "Refer to Red Hat security advisory " + rhsa + " for updates and patch information.");
        m.put("Asset Tags", "Cloud Agent,Internet Facing Assets,[AgentProfile]-Generic-Server,Scanned in 30-D,GEO:REGION:COUNTRY,Not-a-WKS,Category_Server"); m.put("Disabled", "No");
        m.put("Ignored", "No"); m.put("QDS", 95); m.put("QDS Severity", "CRITICAL"); m.put("Patch Released", first.minusDays(4)); m.put("Category", "RedHat");
        m.put("RTI", "Active Attacks,High Lateral Movement,Public Exploit"); m.put("Operating System", "Red Hat Enterprise Linux Server 7.9 Extended Edition (ELS)"); m.put("Last Fixed", "'-");
        m.put("Last Reopened", "'-"); m.put("Times Detected", 84); m.put("Threat", "Successful exploitation of this vulnerability could lead to a security breach."); m.put("Vuln Patchable", "No");
        m.put("Results", "#table cols=\"3\"\nPackage Installed_Version Required_Version\n" + results.replace("_", "__"));
        m.put("New_OS", "Red Hat Enterprise Linux Server 7.9 Extended Edition (ELS)"); m.put("New Title", "Red Hat Update"); m.put("today", today); m.put("SLA/OVERDUE", "Overdue"); m.put("OLD", "No");
        for (int i = 0; i < more.length; i += 2) m.put((String) more[i], more[i + 1]);
        rows.add(m);
        return this;
    }

    public byte[] xlsx() throws IOException {
        try (XSSFWorkbook wb = new XSSFWorkbook(); ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            CellStyle date = wb.createCellStyle();
            date.setDataFormat(wb.createDataFormat().getFormat("m/d/yyyy h:mm"));
            Sheet s = wb.createSheet("Extraction");
            Row h = s.createRow(0);
            for (int i = 0; i < HEADER.size(); i++) h.createCell(i).setCellValue(HEADER.get(i));
            for (Map<String, Object> m : rows) {
                Row r = s.createRow(s.getLastRowNum() + 1);
                for (int i = 0; i < HEADER.size(); i++) {
                    Object v = m.get(HEADER.get(i));
                    if (v == null) continue;
                    Cell c = r.createCell(i);
                    if (v instanceof LocalDateTime d) { c.setCellValue(d); c.setCellStyle(date); }
                    else if (v instanceof Number n) c.setCellValue(n.doubleValue());
                    else c.setCellValue(v.toString());
                }
            }
            wb.write(out);
            return out.toByteArray();
        }
    }

    /** What you get by copying the cells out of Excel */
    public String tabs() {
        StringBuilder sb = new StringBuilder(String.join("\t", HEADER)).append('\n');
        for (Map<String, Object> m : rows) {
            for (int i = 0; i < HEADER.size(); i++) {
                Object v = m.getOrDefault(HEADER.get(i), "");
                String t = v instanceof LocalDateTime d ? d.format(US) : v.toString();
                sb.append(i == 0 ? "" : "\t").append(t.contains("\n") || t.contains("\"") ? "\"" + t.replace("\"", "\"\"") + "\"" : t);
            }
            sb.append('\n');
        }
        return sb.toString();
    }
}
