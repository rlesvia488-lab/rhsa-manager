package com.rhsa.manager.patch;

import java.time.DayOfWeek;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * A weekly window such as "SAT 22:00-04:00", "MON-FRI 01:00-03:00", "MON,WED 23:00-01:00" or
 * "DAILY 00:00-23:59". A window that ends before it starts runs past midnight into the next day.
 */
public record MaintenanceWindow(Set<DayOfWeek> days, LocalTime start, LocalTime end, String text) {

    private static final List<String> NAMES = List.of("MON", "TUE", "WED", "THU", "FRI", "SAT", "SUN");

    public static MaintenanceWindow parse(String text) {
        String t = text.trim().toUpperCase(Locale.ROOT).replaceAll("\\s+", " ");
        String[] parts = t.split(" ");
        if (parts.length != 2) throw new IllegalArgumentException("Bad window '" + text + "', expected e.g. 'SAT 22:00-04:00'");
        Set<DayOfWeek> days = parseDays(parts[0], text);
        String[] times = parts[1].split("-");
        if (times.length != 2) throw new IllegalArgumentException("Bad time range in window '" + text + "'");
        return new MaintenanceWindow(days, LocalTime.parse(pad(times[0])), LocalTime.parse(pad(times[1])), text.trim());
    }

    private static String pad(String hhmm) { return hhmm.length() == 4 ? "0" + hhmm : hhmm; }

    private static Set<DayOfWeek> parseDays(String spec, String text) {
        if (spec.equals("DAILY") || spec.equals("*")) return EnumSet.allOf(DayOfWeek.class);
        Set<DayOfWeek> days = EnumSet.noneOf(DayOfWeek.class);
        for (String piece : spec.split(",")) {
            if (piece.contains("-")) {
                String[] r = piece.split("-");
                int a = day(r[0], text), b = day(r[1], text);
                for (int i = a; ; i = (i + 1) % 7) {
                    days.add(DayOfWeek.of(i + 1));
                    if (i == b) break;
                }
            } else {
                days.add(DayOfWeek.of(day(piece, text) + 1));
            }
        }
        return days;
    }

    private static int day(String s, String text) {
        int i = NAMES.indexOf(s.length() > 3 ? s.substring(0, 3) : s);
        if (i < 0) throw new IllegalArgumentException("Unknown day '" + s + "' in window '" + text + "'");
        return i;
    }

    public boolean contains(LocalDateTime now) {
        LocalTime time = now.toLocalTime();
        DayOfWeek day = now.getDayOfWeek();
        if (!end.isBefore(start)) {
            return days.contains(day) && !time.isBefore(start) && !time.isAfter(end);
        }
        // crosses midnight
        return (days.contains(day) && !time.isBefore(start))
                || (days.contains(day.minus(1)) && time.isBefore(end));
    }
}
