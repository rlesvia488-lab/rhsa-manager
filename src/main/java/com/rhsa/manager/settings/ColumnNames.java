package com.rhsa.manager.settings;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.rhsa.manager.config.AppProperties;
import com.rhsa.manager.ingest.QualysCsvParser;
import org.springframework.stereotype.Service;

import java.util.*;

/** Extra names for the columns of the weekly file, added on the Settings page on top of the built-in ones. */
@Service
public class ColumnNames {
    private static final String KEY = "import.columns";
    private static final ObjectMapper JSON = new ObjectMapper();
    private final AppSettingRepository settings;
    private final AppProperties props;

    public ColumnNames(AppSettingRepository settings, AppProperties props) {
        this.settings = settings;
        this.props = props;
    }

    public record Field(String field, List<String> own, List<String> builtIn) {}

    private Map<String, List<String>> own() {
        try {
            AppSetting s = settings.findById(KEY).orElse(null);
            return s == null ? Map.of() : JSON.readValue(s.value, new TypeReference<>() {});
        } catch (JsonProcessingException e) {
            return Map.of();
        }
    }

    /** From the page and from the configuration file together. */
    public Map<String, List<String>> extra() {
        Map<String, List<String>> m = new HashMap<>();
        own().forEach((k, v) -> m.computeIfAbsent(k, x -> new ArrayList<>()).addAll(v));
        props.getImporting().getColumns().forEach((k, v) -> m.computeIfAbsent(k, x -> new ArrayList<>()).addAll(v));
        return m;
    }

    public List<Field> view() {
        Map<String, List<String>> own = own();
        return QualysCsvParser.NAMES.entrySet().stream().sorted(Map.Entry.comparingByKey()).map(e -> new Field(e.getKey(), own.getOrDefault(e.getKey(), List.of()), e.getValue())).toList();
    }

    public void save(Map<String, List<String>> in) {
        Map<String, List<String>> clean = new TreeMap<>();
        in.forEach((k, v) -> {
            if (!QualysCsvParser.NAMES.containsKey(k)) throw new IllegalArgumentException("Unknown field " + k);
            List<String> l = v == null ? List.of() : v.stream().filter(Objects::nonNull).map(String::trim).filter(s -> !s.isEmpty()).distinct().toList();
            if (!l.isEmpty()) clean.put(k, l);
        });
        AppSetting s = settings.findById(KEY).orElseGet(AppSetting::new);
        s.name = KEY;
        try { s.value = JSON.writeValueAsString(clean); } catch (JsonProcessingException e) { throw new IllegalArgumentException(e.getMessage()); }
        if (s.value.length() > 8000) throw new IllegalArgumentException("Too many names");
        settings.save(s);
    }
}
