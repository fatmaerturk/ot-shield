package com.safetech.otshield.service.intel;

import com.safetech.otshield.model.HoneypotLog;
import org.springframework.stereotype.Component;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Maps a single honeypot observation to a MITRE ATT&CK for ICS technique ID,
 * and holds the per-technique "specificity weight" used by APT-overlap scoring.
 *
 * NOTE: the attackType -> technique rules here intentionally mirror
 * {@code TTPAnalysisService.mapToTechnique(...)}. They are kept as a separate,
 * single-purpose component (rather than refactoring the perf-critical, pre-cached
 * TTPAnalysisService) so the two must be kept in sync by hand if the rules change.
 *
 * The observable technique vocabulary is deliberately small - a honeypot only
 * sees recon / initial-access / impact-ish behaviour, never a full in-network
 * kill chain - so overlap scoring must weight the rare, actor-specific
 * techniques (unauthorized command message, change operating mode) far above the
 * ubiquitous ones (discovery / enumeration) that every internet scanner trips.
 */
@Component
public class IcsAttackMapper {

    /** Human-readable label per technique ID (ATT&CK for ICS). */
    public static final Map<String, String> TECHNIQUE_LABELS = new LinkedHashMap<>();
    /** Specificity weight in [0,1]: how actor-discriminating this technique is. */
    public static final Map<String, Double> TECHNIQUE_WEIGHTS = new LinkedHashMap<>();

    static {
        put("T0840", "Network Connection Enumeration", 0.10); // ubiquitous
        put("T0846", "Remote System Discovery",        0.10); // ubiquitous
        put("T0812", "Default Credentials",            0.50);
        put("T0859", "Valid Accounts",                 0.60);
        put("T0858", "Change Operating Mode",          0.80);
        put("T0855", "Unauthorized Command Message",   0.90); // actual ICS manipulation
    }

    private static void put(String id, String label, double weight) {
        TECHNIQUE_LABELS.put(id, label);
        TECHNIQUE_WEIGHTS.put(id, weight);
    }

    /** Techniques so common they carry no attribution value on their own. */
    public static boolean isUbiquitous(String techniqueId) {
        return "T0840".equals(techniqueId) || "T0846".equals(techniqueId);
    }

    public static String label(String techniqueId) {
        return TECHNIQUE_LABELS.getOrDefault(techniqueId, techniqueId);
    }

    public static double weight(String techniqueId) {
        return TECHNIQUE_WEIGHTS.getOrDefault(techniqueId, 0.10);
    }

    /** Map one honeypot log to a single bare ATT&CK for ICS technique ID. */
    public String techniqueId(HoneypotLog l) {
        return techniqueIdFromType(l.getAttackType());
    }

    /** Core mapping, from a raw attackType string (used by batch/badge scoring). */
    public String techniqueIdFromType(String attackType) {
        String type = attackType == null ? "" : attackType.toLowerCase();
        if (type.contains("brute")) return "T0812";
        if (type.contains("write") || type.contains("control")) return "T0855";
        if (type.contains("read") || type.contains("interrogation")) return "T0846";
        if (type.contains("login") || type.contains("auth")) return "T0859";
        if (type.contains("exception")) return "T0858";
        if (type.contains("scan") || type.contains("probe")) return "T0846";
        return "T0840";
    }
}
