package com.rhsa.manager.ingest;

import java.time.*;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeFormatterBuilder;
import java.time.format.DateTimeParseException;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Reads the "first / last detected" dates of one file. 03/04/2026 can mean two days, so the order is worked out from the
 * whole file: a day above 12 settles it; otherwise the order that puts no date in the future wins, else month first (Qualys default).
 */
final class ScanDates {
    private static final Pattern NUMERIC = Pattern.compile("^(\\d{1,2})[/.-](\\d{1,2})[/.-](\\d{4}|\\d{2})(?:[ T,]+(?:at |a )?(\\d{1,2}):(\\d{2})(?::(\\d{2}))?\\s*([AaPp][Mm])?)?");
    private static final Pattern ISO = Pattern.compile("^(\\d{4})[/.-](\\d{1,2})[/.-](\\d{1,2})(?:[ T,]+(\\d{1,2}):(\\d{2})(?::(\\d{2}))?)?");
    private static final Pattern OFFSET = Pattern.compile("(?:GMT|UTC)?\\s*([+-])(\\d{2}):?(\\d{2})?\\)?$");
    private static final List<DateTimeFormatter> NAMED = new ArrayList<>();
    static {
        for (String p : List.of("MMM d, yyyy h:mm[:ss] a", "MMM d, yyyy H:mm[:ss]", "MMM d, yyyy", "d MMM yyyy H:mm[:ss]", "d MMM yyyy", "d-MMM-yyyy H:mm[:ss]", "d-MMM-yyyy")) {
            for (Locale l : List.of(Locale.ENGLISH, Locale.FRENCH)) {
                NAMED.add(new DateTimeFormatterBuilder().parseCaseInsensitive().appendPattern(p).toFormatter(l));
            }
        }
    }

    enum Order { MONTH_FIRST, DAY_FIRST }

    private final ZoneId zone;
    private final Order order;
    final boolean guessed;

    ScanDates(Collection<String> samples, ZoneId zone, Instant now) {
        this.zone = zone;
        boolean day = false, month = false, any = false, monthFuture = false, dayFuture = false;
        for (String s : samples) {
            Matcher m = s == null ? null : NUMERIC.matcher(s.trim());
            if (m == null || !m.find()) continue;
            any = true;
            int a = Integer.parseInt(m.group(1)), b = Integer.parseInt(m.group(2));
            if (a > 12) day = true;
            if (b > 12) month = true;
            monthFuture |= future(numeric(m, Order.MONTH_FIRST, s), now);
            dayFuture |= future(numeric(m, Order.DAY_FIRST, s), now);
        }
        this.order = day && !month ? Order.DAY_FIRST : month ? Order.MONTH_FIRST : monthFuture && !dayFuture ? Order.DAY_FIRST : Order.MONTH_FIRST;
        this.guessed = any && !day && !month && monthFuture == dayFuture;
    }

    private static boolean future(Instant i, Instant now) { return i != null && i.isAfter(now.plus(Duration.ofDays(2))); }

    /** Null when the text is not a date. A date without a time counts as the start of that day. */
    Instant parse(String raw) {
        if (raw == null || raw.isBlank()) return null;
        String s = raw.trim();
        try { return OffsetDateTime.parse(s).toInstant(); } catch (DateTimeParseException ignored) { }
        Matcher m = ISO.matcher(s);
        if (m.find()) return build(m.group(1), m.group(2), m.group(3), m.group(4), m.group(5), m.group(6), null, s.substring(m.end()));
        m = NUMERIC.matcher(s);
        if (m.find()) return numeric(m, order, s);
        for (DateTimeFormatter f : NAMED) {
            try {
                var t = f.parseBest(s.replaceAll("\\s+", " "), LocalDateTime::from, LocalDate::from);
                return (t instanceof LocalDateTime l ? l : ((LocalDate) t).atStartOfDay()).atZone(zone).toInstant();
            } catch (DateTimeException ignored) { }
        }
        return null;
    }

    private Instant numeric(Matcher m, Order o, String s) {
        String year = m.group(3).length() == 2 ? "20" + m.group(3) : m.group(3);
        return build(year, o == Order.DAY_FIRST ? m.group(2) : m.group(1), o == Order.DAY_FIRST ? m.group(1) : m.group(2),
                m.group(4), m.group(5), m.group(6), m.group(7), s.substring(m.end()));
    }

    private Instant build(String y, String mo, String d, String h, String mi, String se, String ampm, String rest) {
        try {
            int hour = h == null ? 0 : Integer.parseInt(h);
            if (ampm != null) hour = hour % 12 + (ampm.equalsIgnoreCase("pm") ? 12 : 0);
            LocalDateTime t = LocalDateTime.of(Integer.parseInt(y), Integer.parseInt(mo), Integer.parseInt(d), hour,
                    mi == null ? 0 : Integer.parseInt(mi), se == null ? 0 : Integer.parseInt(se));
            Matcher off = OFFSET.matcher(rest.trim());
            ZoneId z = zone;
            if (off.find()) {
                int sign = off.group(1).equals("-") ? -1 : 1;
                z = ZoneOffset.ofHoursMinutes(sign * Integer.parseInt(off.group(2)), off.group(3) == null ? 0 : sign * Integer.parseInt(off.group(3)));
            } else if (rest.matches("(?i).*(GMT|UTC|Z).*")) z = ZoneOffset.UTC;
            return t.atZone(z).toInstant();
        } catch (DateTimeException e) {
            return null;
        }
    }
}
