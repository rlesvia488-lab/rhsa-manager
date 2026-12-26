package com.rhsa.manager.report;

import com.rhsa.manager.domain.Finding;
import com.rhsa.manager.domain.FindingStatus;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;

/** One self-contained page for managers and auditors: opens offline in any browser and prints to PDF. */
final class HtmlReport {
    private static final int MAX = 500;

    private HtmlReport() {}

    static byte[] render(String heading, Map<String, ?> summary, Map<String, long[]> areas, List<String[]> advisories, List<String[]> wrong, List<Finding> list,
                         ReportService rs, Instant now) {
        StringBuilder h = new StringBuilder(64_000);
        List<Finding> fixed = list.stream().filter(f -> f.status == FindingStatus.PATCHED_VERIFIED).toList();
        List<Finding> open = list.stream().filter(f -> !f.status.isClosed())
                .sorted(Comparator.comparing((Finding f) -> f.severity == null ? "" : f.severity).reversed().thenComparing(f -> f.host.ip)).toList();
        long done = list.stream().filter(f -> f.status.isClosed()).count();
        long returned = list.stream().filter(ReportService::cameBack).count();
        long overdue = list.stream().filter(f -> rs.isOverdue(f, now)).count();

        h.append("<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width'><title>").append(e(heading))
                .append("</title><style>").append(CSS).append("</style><body><h1>").append(e(heading)).append("</h1><div class=tiles>");
        tile(h, list.isEmpty() ? "-" : Math.round(done * 1000.0 / list.size()) / 10.0 + "%", "of " + list.size() + " findings fixed");
        tile(h, String.valueOf(list.stream().map(f -> f.host.id).distinct().count()), "servers");
        tile(h, String.valueOf(open.size()), "not fixed yet");
        tile(h, String.valueOf(overdue), "past their due date");
        tile(h, String.valueOf(returned), "fixed before and came back");
        h.append("</div><h2>By area</h2><table class=areas><tr><th>Area<th>Progress<th class=n>Fixed<th class=n>Open<th class=n>Other</tr>");
        areas.forEach((k, v) -> {
            double t = Math.max(1, v[0] + v[1] + v[2]);
            h.append("<tr><td>").append(e(k)).append("<td><div class=bar><i style='width:").append(100 * v[0] / t).append("%;background:#0aac23'></i><i style='width:")
                    .append(100 * v[1] / t).append("%;background:#dc3c3d'></i><i style='width:").append(100 * v[2] / t).append("%;background:#f18a59'></i></div>");
            for (long x : v) h.append("<td class=n>").append(x);
            h.append("</tr>");
        });
        h.append("</table><p class=m>Other = waiting for a reboot, needs a decision, or accepted exception.</p>");

        List<String[]> look = wrong.stream().filter(r -> !r[0].equals("INFO")).toList();
        h.append("<h2>Does not look right</h2><p class=m>Where the weekly file, the history and the server do not agree.</p>");
        if (look.isEmpty()) h.append("<p>Nothing: the file and the servers agree.</p>");
        else {
            h.append("<table><tr><th>Level<th>What<th>Server<th>Trigram<th>Env<th>Advisory<th>Details</tr>");
            for (String[] r : look.subList(0, Math.min(200, look.size()))) {
                h.append("<tr><td>").append(e(r[0])).append("<td>").append(e(r[1])).append("<td>").append(e(r[2])).append("<br><span class=m>").append(e(r[3])).append("</span><td>").append(e(r[4]))
                        .append("<td>").append(e(r[5])).append("<td class=c>").append(e(r[6])).append("<td>").append(e(r[8])).append("</tr>");
            }
            h.append("</table>");
            if (look.size() > 200) h.append("<p class=m>First 200 of ").append(look.size()).append("; all are in the Excel file.</p>");
        }

        h.append("<h2>To patch, by advisory</h2>");
        if (advisories.isEmpty()) h.append("<p>Nothing.</p>");
        else {
            h.append("<table><tr><th>Advisory<th>Title<th>Needed<th class=n>Servers<th class=n>Came back<th>Trigrams</tr>");
            for (String[] r : advisories.subList(0, Math.min(50, advisories.size()))) {
                h.append("<tr><td class=c>").append(e(r[0])).append("<td>").append(e(r[3])).append("<td class=c>").append(e(r[4]))
                        .append("<td class=n>").append(e(r[5])).append("<td class=n>").append(e(r[6])).append("<td>").append(e(r[8])).append("</tr>");
            }
            h.append("</table>");
            if (advisories.size() > 50) h.append("<p class=m>First 50 of ").append(advisories.size()).append("; all are in the Excel file.</p>");
        }

        h.append("<h2>Not fixed yet, with next step</h2>");
        if (open.isEmpty()) h.append("<p>None.</p>");
        else {
            h.append("<table><tr><th>Server<th>Advisory<th>Severity<th>Title<th>Due<th>Owner<th>Next step or plan of action</tr>");
            for (Finding f : open.subList(0, Math.min(MAX, open.size()))) {
                h.append("<tr><td>").append(e(f.host.ip)).append("<br><span class=m>").append(e(f.host.hostname)).append("</span><td class=c>").append(e(f.advisory.rhsaId))
                        .append("<td>").append(e(f.severity)).append("<td>").append(e(f.title)).append("<td").append(rs.isOverdue(f, now) ? " class=late>" : ">")
                        .append(f.targetDate != null ? f.targetDate : rs.dueDate(f)).append("<td>").append(e(f.owner)).append("<td>")
                        .append(e(f.actionPlan != null ? f.actionPlan : Advice.nextStep(f))).append("</tr>");
            }
            h.append("</table>");
            more(h, open.size());
        }

        h.append("<h2>Fixed, with proof</h2>");
        if (fixed.isEmpty()) h.append("<p>None.</p>");
        for (Finding f : fixed.subList(0, Math.min(MAX, fixed.size()))) {
            h.append("<details><summary><b>").append(e(f.host.ip)).append("</b> ").append(e(f.host.hostname)).append(" &middot; <span class=c>").append(e(f.advisory.rhsaId))
                    .append("</span> &middot; ").append(e(f.title)).append(" &middot; <span class=m>verified ").append(ReportService.fmt(f.verifiedAt))
                    .append("</span></summary><pre>").append(e(f.evidence)).append("</pre></details>");
        }
        more(h, fixed.size());
        h.append("<h2>Totals</h2><table class=areas>");
        summary.forEach((k, v) -> h.append("<tr><td>").append(e(k)).append("<td class=n>").append(e(String.valueOf(v))).append("</tr>"));
        h.append("</table><p class=m>Every status comes from a check on the server itself, not from the scanner file.</p></body></html>");
        return h.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static void more(StringBuilder h, int n) {
        if (n > MAX) h.append("<p class=m>First ").append(MAX).append(" of ").append(n).append("; all are in the Excel file.</p>");
    }

    private static void tile(StringBuilder h, String v, String l) {
        h.append("<div><b>").append(e(v)).append("</b><span>").append(e(l)).append("</span></div>");
    }

    private static String e(String s) {
        return s == null ? "" : s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;").replace("'", "&#39;");
    }

    private static final String CSS = """
            body{font:14px/1.45 -apple-system,"Segoe UI",Roboto,sans-serif;color:#1d2330;max-width:1200px;margin:32px auto;padding:0 20px}
            h1{font-size:22px}h2{font-size:17px;margin:32px 0 8px}
            .tiles{display:flex;gap:12px;flex-wrap:wrap}.tiles div{border:1px solid #e3e6eb;border-radius:8px;padding:12px 16px;min-width:150px}
            .tiles b{display:block;font-size:24px}.tiles span,.m{color:#667085}
            table{border-collapse:collapse;width:100%}th,td{text-align:left;vertical-align:top;padding:6px 8px;border-bottom:1px solid #e3e6eb}
            th{color:#667085;font-size:12px}.n{text-align:right;font-variant-numeric:tabular-nums}.c{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12.5px;overflow-wrap:anywhere}
            .areas{max-width:760px}.bar{display:flex;height:12px;border-radius:3px;overflow:hidden;background:#f2f4f7;min-width:200px;print-color-adjust:exact;-webkit-print-color-adjust:exact}
            .late{color:#b42318;font-weight:600}details{border-bottom:1px solid #e3e6eb;padding:6px 0}summary{cursor:pointer}
            pre{background:#f5f6f8;padding:10px;border-radius:6px;white-space:pre-wrap;font-size:12px;overflow-wrap:anywhere}
            @media print{body{margin:0;max-width:none}}
            """;
}
