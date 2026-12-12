package com.safetech.otshield.dto.threatintel;

import lombok.Data;
import java.util.List;

/**
 * Fleet-wide attacker aggregates for the page hero + the country filter options,
 * so the hero KPIs and the country dropdown no longer require the full attacker
 * list on the client (the list itself is now paginated).
 */
@Data
public class AttackerIntelStatsDTO {
    private long total;
    private int avgScore;
    private long blocked;
    private long totalTechniques;
    private String topTactic;
    private int uniqueCountries;
    private List<CountryOption> countries;   // code + display name, sorted by name

    @Data
    public static class CountryOption {
        private String code;
        private String name;
    }

    public static CountryOption country(String code, String name) {
        CountryOption o = new CountryOption();
        o.setCode(code);
        o.setName(name);
        return o;
    }
}
