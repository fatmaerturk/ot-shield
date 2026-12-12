package com.safetech.otshield.service.intel;

import com.safetech.otshield.model.HoneypotLog;
import com.safetech.otshield.repository.HoneypotLogRepository;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;

/**
 * Candidate APT / threat-group overlap for a single attacker IP.
 *
 * This is <b>TTP-similarity scoring, not attribution</b>. It compares the
 * ATT&CK for ICS techniques we actually observed from this IP against a curated
 * catalog of ICS threat groups ({@link ThreatGroupCatalog}) and returns the
 * closest candidates with an explicit confidence and caveat. Honeypot traffic is
 * overwhelmingly opportunistic, so the common, honest answer is "no actor-specific
 * overlap — commodity scanning", and confidence is never "confirmed".
 */
@Service
public class AptOverlapService {

    private final HoneypotLogRepository logRepo;
    private final IcsAttackMapper mapper;
    private final ThreatGroupCatalog catalog;

    public AptOverlapService(HoneypotLogRepository logRepo,
                             IcsAttackMapper mapper,
                             ThreatGroupCatalog catalog) {
        this.logRepo = logRepo;
        this.mapper = mapper;
        this.catalog = catalog;
    }

    public Map<String, Object> overlapForIp(String ip) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("sourceIp", ip);
        out.put("method", "ATT&CK for ICS technique overlap (TTP similarity, not attribution)");
        out.put("disclaimer",
            "Honeypot observations are mostly opportunistic. Matches indicate that the "
            + "observed techniques are consistent with a group's documented tradecraft — "
            + "they are NOT confirmation that this actor is the group. Confidence is "
            + "capped; IP and geolocation are not used for attribution.");

        List<HoneypotLog> logs = logRepo.findBySourceIpOrderByTimestampDesc(ip);
        out.put("totalEvents", logs.size());

        if (logs.size() < 2) {
            out.put("verdict", "INSUFFICIENT_DATA");
            out.put("summary", "Too few observations from this IP to assess TTP overlap.");
            out.put("observedTechniques", List.of());
            out.put("candidates", List.of());
            return out;
        }

        // Observed technique set (bare IDs) + protocols.
        Set<String> observed = logs.stream()
            .map(mapper::techniqueId)
            .collect(Collectors.toCollection(TreeSet::new));
        Set<String> protocols = logs.stream()
            .map(HoneypotLog::getProtocol).filter(Objects::nonNull).filter(s -> !s.isBlank())
            .map(String::toUpperCase)
            .collect(Collectors.toCollection(TreeSet::new));

        out.put("observedTechniques", observed.stream()
            .map(t -> techniqueView(t))
            .collect(Collectors.toList()));
        out.put("protocols", new ArrayList<>(protocols));

        // Honesty guard: only ubiquitous discovery/enumeration observed -> commodity.
        boolean onlyUbiquitous = observed.stream().allMatch(IcsAttackMapper::isUbiquitous);
        if (onlyUbiquitous) {
            out.put("verdict", "NO_OVERLAP");
            out.put("summary",
                "Only ubiquitous discovery/enumeration techniques observed — consistent "
                + "with commodity, opportunistic scanning. No actor-specific overlap.");
            out.put("candidates", List.of());
            return out;
        }

        double observedWeight = observed.stream()
            .mapToDouble(IcsAttackMapper::weight).sum();

        List<Map<String, Object>> candidates = new ArrayList<>();
        for (ThreatGroupCatalog.ThreatGroup g : catalog.all()) {
            Set<String> matched = new TreeSet<>(observed);
            matched.retainAll(g.techniqueIds());
            if (matched.isEmpty()) continue;

            double weightedMatch = matched.stream().mapToDouble(IcsAttackMapper::weight).sum();
            double topWeight = matched.stream().mapToDouble(IcsAttackMapper::weight).max().orElse(0);
            // How much of what THIS attacker specifically did aligns with the group.
            double coverage = observedWeight > 0 ? weightedMatch / observedWeight : 0;
            // Absolute strength of the matched techniques (a single strong unique
            // technique like T0855 should already score meaningfully).
            double strength = Math.min(1.0, weightedMatch / 1.2);
            double score = Math.min(1.0, 0.6 * strength + 0.4 * coverage);

            String confidence = confidenceFor(topWeight, protocols);

            Map<String, Object> c = new LinkedHashMap<>();
            c.put("groupId", g.id());
            c.put("name", g.name());
            c.put("aliases", g.aliases());
            c.put("score", round(score));
            c.put("confidence", confidence);
            c.put("matchedTechniques", matched.stream()
                .map(this::techniqueView).collect(Collectors.toList()));
            c.put("targetedSectors", g.targetedSectors());
            c.put("reference", g.reference());
            c.put("basis", g.note());
            candidates.add(c);
        }

        candidates.sort(Comparator.comparingDouble(
            (Map<String, Object> c) -> ((Number) c.get("score")).doubleValue()).reversed());
        if (candidates.size() > 4) candidates = candidates.subList(0, 4);

        out.put("candidates", candidates);
        if (candidates.isEmpty()) {
            out.put("verdict", "NO_OVERLAP");
            out.put("summary", "Observed techniques did not align with any catalog group.");
        } else {
            out.put("verdict", "CANDIDATE_OVERLAP");
            out.put("summary", candidates.size()
                + " candidate group(s) share observable TTPs with this attacker. "
                + "Treat as leads for analyst review, not attribution.");
        }
        return out;
    }

    /** Confidence is deliberately conservative and never "confirmed". */
    private String confidenceFor(double topMatchedWeight, Set<String> protocols) {
        boolean icsProto = protocols.stream().anyMatch(p ->
            Set.of("MODBUS", "S7COMM", "IEC104", "DNP3", "ENIP", "BACNET").contains(p));
        if (topMatchedWeight >= 0.8 && icsProto) return "Moderate";   // strong unique ICS technique on an ICS protocol
        if (topMatchedWeight >= 0.6) return "Low";
        return "Speculative";
    }

    private Map<String, Object> techniqueView(String id) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("label", IcsAttackMapper.label(id));
        m.put("ubiquitous", IcsAttackMapper.isUbiquitous(id));
        return m;
    }

    private double round(double v) {
        return Math.round(v * 100.0) / 100.0;
    }
}
