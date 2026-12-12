package com.safetech.otshield.service.intel;

import com.safetech.otshield.model.HoneypotLog;
import com.safetech.otshield.repository.HoneypotLogRepository;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Collectors;

/**
 * Candidate APT / threat-group TTP overlap for attacker IPs.
 *
 * TTP-similarity scoring, NOT attribution. Compares the ATT&CK for ICS techniques
 * actually observed from an IP against a curated ICS threat-group catalog
 * ({@link ThreatGroupCatalog}). Honeypot traffic is overwhelmingly opportunistic,
 * so the common, honest answer is "no actor-specific overlap", and confidence is
 * never "confirmed".
 *
 * Two entry points, one scoring function so the list badge and the detail card
 * always agree:
 *  - {@link #overlapForIp(String)}  : full per-IP detail (the Attacker-TTPs card).
 *  - {@link #badgeFor(String)}      : O(1) top-candidate badge for the list, served
 *    from a TTL-cached index built in one aggregate query.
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

    // ─────────────────────────── detail (per IP) ───────────────────────────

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

        Set<String> observed = logs.stream()
            .map(mapper::techniqueId)
            .collect(Collectors.toCollection(TreeSet::new));
        Set<String> protocols = logs.stream()
            .map(HoneypotLog::getProtocol).filter(Objects::nonNull).filter(s -> !s.isBlank())
            .map(String::toUpperCase)
            .collect(Collectors.toCollection(TreeSet::new));

        out.put("observedTechniques", observed.stream().map(this::techniqueView).collect(Collectors.toList()));
        out.put("protocols", new ArrayList<>(protocols));

        if (observed.stream().allMatch(IcsAttackMapper::isUbiquitous)) {
            out.put("verdict", "NO_OVERLAP");
            out.put("summary",
                "Only ubiquitous discovery/enumeration techniques observed — consistent "
                + "with commodity, opportunistic scanning. No actor-specific overlap.");
            out.put("candidates", List.of());
            return out;
        }

        List<Scored> scored = scoreGroups(observed, protocols);
        List<Map<String, Object>> candidates = new ArrayList<>();
        for (Scored s : scored) {
            Map<String, Object> c = new LinkedHashMap<>();
            c.put("groupId", s.g.id());
            c.put("name", s.g.name());
            c.put("aliases", s.g.aliases());
            c.put("score", s.score);
            c.put("confidence", s.confidence);
            c.put("matchedTechniques", s.matched.stream().map(this::techniqueView).collect(Collectors.toList()));
            c.put("targetedSectors", s.g.targetedSectors());
            c.put("reference", s.g.reference());
            c.put("basis", s.g.note());
            candidates.add(c);
            if (candidates.size() >= 4) break;
        }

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

    // ─────────────────────────── shared scoring ───────────────────────────

    private static final class Scored {
        final ThreatGroupCatalog.ThreatGroup g;
        final double score;
        final String confidence;
        final Set<String> matched;
        Scored(ThreatGroupCatalog.ThreatGroup g, double score, String confidence, Set<String> matched) {
            this.g = g; this.score = score; this.confidence = confidence; this.matched = matched;
        }
    }

    /** Score every catalog group against an observed technique set, best first. */
    private List<Scored> scoreGroups(Set<String> observed, Set<String> protocols) {
        double observedWeight = observed.stream().mapToDouble(IcsAttackMapper::weight).sum();
        List<Scored> out = new ArrayList<>();
        for (ThreatGroupCatalog.ThreatGroup g : catalog.all()) {
            Set<String> matched = new TreeSet<>(observed);
            matched.retainAll(g.techniqueIds());
            if (matched.isEmpty()) continue;

            double weightedMatch = matched.stream().mapToDouble(IcsAttackMapper::weight).sum();
            double topWeight = matched.stream().mapToDouble(IcsAttackMapper::weight).max().orElse(0);
            double coverage = observedWeight > 0 ? weightedMatch / observedWeight : 0;
            double strength = Math.min(1.0, weightedMatch / 1.2);
            double score = Math.min(1.0, 0.6 * strength + 0.4 * coverage);
            out.add(new Scored(g, round(score), confidenceFor(topWeight, protocols), matched));
        }
        out.sort(Comparator.comparingDouble((Scored s) -> s.score).reversed());
        return out;
    }

    /** Confidence is deliberately conservative and never "confirmed". */
    private String confidenceFor(double topMatchedWeight, Set<String> protocols) {
        boolean icsProto = protocols.stream().anyMatch(p ->
            Set.of("MODBUS", "S7COMM", "IEC104", "DNP3", "ENIP", "BACNET").contains(p));
        if (topMatchedWeight >= 0.8 && icsProto) return "Moderate";
        if (topMatchedWeight >= 0.6) return "Low";
        return "Speculative";
    }

    // ─────────────────────────── list badge index ───────────────────────────

    /** Compact top-candidate flag for the attacker list. */
    public record AptBadge(boolean match, String topGroup, String confidence) {}

    private static final long BADGE_TTL_MS = 120_000;
    private volatile Map<String, AptBadge> badgeIndex = Map.of();
    private volatile long badgeBuiltAt = 0L;
    private final AtomicBoolean badgeBuilding = new AtomicBoolean(false);

    /** Null if this IP has no candidate overlap (or index not yet built). */
    public AptBadge badgeFor(String ip) {
        maybeRefreshBadges();
        return badgeIndex.get(ip);
    }

    private void maybeRefreshBadges() {
        long now = System.currentTimeMillis();
        if (now - badgeBuiltAt < BADGE_TTL_MS && !badgeIndex.isEmpty()) return;
        if (badgeIndex.isEmpty()) {
            buildBadges();                         // first build: synchronous (one cheap aggregate)
        } else if (badgeBuilding.compareAndSet(false, true)) {
            CompletableFuture.runAsync(() -> {     // stale: serve current, refresh off-thread
                try { buildBadges(); } catch (Exception ignored) { } finally { badgeBuilding.set(false); }
            });
        }
    }

    private void buildBadges() {
        List<Object[]> rows = logRepo.attackTypeProtocolCountsByIp();
        Map<String, Set<String>> techByIp = new HashMap<>();
        Map<String, Set<String>> protoByIp = new HashMap<>();
        Map<String, Long> cntByIp = new HashMap<>();
        for (Object[] r : rows) {
            String ip = (String) r[0];
            if (ip == null) continue;
            String atype = r[1] == null ? null : r[1].toString();
            String proto = r[2] == null ? null : r[2].toString();
            long cnt = r[3] == null ? 0 : ((Number) r[3]).longValue();
            techByIp.computeIfAbsent(ip, k -> new TreeSet<>()).add(mapper.techniqueIdFromType(atype));
            if (proto != null && !proto.isBlank()) {
                protoByIp.computeIfAbsent(ip, k -> new TreeSet<>()).add(proto.toUpperCase());
            }
            cntByIp.merge(ip, cnt, Long::sum);
        }

        Map<String, AptBadge> idx = new HashMap<>();
        for (Map.Entry<String, Set<String>> e : techByIp.entrySet()) {
            String ip = e.getKey();
            if (cntByIp.getOrDefault(ip, 0L) < 2) continue;              // INSUFFICIENT_DATA
            Set<String> observed = e.getValue();
            if (observed.stream().allMatch(IcsAttackMapper::isUbiquitous)) continue; // commodity
            List<Scored> scored = scoreGroups(observed, protoByIp.getOrDefault(ip, Set.of()));
            if (scored.isEmpty()) continue;
            Scored top = scored.get(0);
            idx.put(ip, new AptBadge(true, top.g.name(), top.confidence));
        }
        badgeIndex = idx;
        badgeBuiltAt = System.currentTimeMillis();
    }

    // ─────────────────────────── helpers ───────────────────────────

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
