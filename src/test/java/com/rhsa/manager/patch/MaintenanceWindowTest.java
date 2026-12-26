package com.rhsa.manager.patch;

import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class MaintenanceWindowTest {
    // 2026-12-12 is a Saturday
    private static LocalDateTime at(int day, int h, int m) { return LocalDateTime.of(2026, 12, day, h, m); }

    @Test
    void windowAcrossMidnight() {
        var w = MaintenanceWindow.parse("SAT 22:00-04:00");
        assertThat(w.contains(at(12, 21, 59))).isFalse();
        assertThat(w.contains(at(12, 22, 0))).isTrue();
        assertThat(w.contains(at(13, 3, 59))).isTrue();  // Sunday morning, continues Saturday's window
        assertThat(w.contains(at(13, 4, 0))).isFalse();
        assertThat(w.contains(at(13, 23, 0))).isFalse(); // Sunday night is not in the window
    }

    @Test
    void dayRangesAndLists() {
        var w = MaintenanceWindow.parse("mon-fri 01:00-03:00");
        assertThat(w.contains(at(14, 2, 0))).isTrue();   // Monday
        assertThat(w.contains(at(12, 2, 0))).isFalse();  // Saturday
        var wrap = MaintenanceWindow.parse("FRI-MON 00:00-23:59");
        assertThat(wrap.contains(at(13, 12, 0))).isTrue(); // Sunday
        assertThat(wrap.contains(at(15, 12, 0))).isFalse(); // Tuesday
        assertThat(MaintenanceWindow.parse("DAILY 0:00-23:59").contains(at(16, 9, 30))).isTrue();
        assertThat(MaintenanceWindow.parse("MON,WED 10:00-11:00").contains(at(16, 10, 30))).isTrue(); // Wednesday
    }

    @Test
    void badConfigFailsFast() {
        assertThatThrownBy(() -> MaintenanceWindow.parse("SOMEDAY 10:00-11:00")).isInstanceOf(IllegalArgumentException.class);
    }
}
