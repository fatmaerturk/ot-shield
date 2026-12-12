package com.safetech.otshield.service.intel;

import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Set;

/**
 * Static, curated catalog of ICS-relevant threat groups and the subset of the
 * honeypot-observable ATT&CK for ICS techniques each is publicly documented to use.
 *
 * Source: MITRE ATT&CK for ICS "Groups" (https://attack.mitre.org/groups/ and the
 * ICS matrix). Technique sets are intentionally restricted to the techniques this
 * platform can actually observe from a honeypot (see {@link IcsAttackMapper}); a
 * group's full real-world tradecraft is far broader. This is reference data, not a
 * live feed, and overlap against it is a TTP-similarity signal — never attribution.
 */
@Component
public class ThreatGroupCatalog {

    /** One documented ICS threat group. */
    public record ThreatGroup(
            String id,                 // MITRE group id where one exists, else internal
            String name,
            List<String> aliases,
            Set<String> techniqueIds,  // observable-vocabulary subset only
            List<String> targetedSectors,
            String reference,
            String note                // one-line, honest description of the overlap basis
    ) {}

    private static final List<ThreatGroup> GROUPS = List.of(
        new ThreatGroup(
            "G0034", "Sandworm Team",
            List.of("ELECTRUM", "Voodoo Bear", "Iridium", "BlackEnergy actor"),
            Set.of("T0855", "T0859"),
            List.of("Electric power", "Government"),
            "https://attack.mitre.org/groups/G0034/",
            "Industroyer/CrashOverride issued unauthorized command messages to RTUs "
                + "using valid accounts — overlaps when an attacker sends ICS control writes."
        ),
        new ThreatGroup(
            "ICS-XENOTIME", "XENOTIME",
            List.of("TEMP.Veles", "TRITON/TRISIS actor"),
            Set.of("T0858", "T0859"),
            List.of("Oil & gas", "Safety instrumented systems"),
            "https://attack.mitre.org/software/S0609/",
            "TRITON reprogrammed safety controllers (change operating mode) via valid "
                + "accounts — overlaps when an attacker probes controller mode/program state."
        ),
        new ThreatGroup(
            "G0035", "Dragonfly",
            List.of("Energetic Bear", "BERSERK BEAR", "Crouching Yeti", "TEMP.Isotope"),
            Set.of("T0846", "T0840", "T0859", "T0812"),
            List.of("Energy", "Critical manufacturing"),
            "https://attack.mitre.org/groups/G0035/",
            "Long-running energy-sector reconnaissance and credential access — overlaps "
                + "with sustained ICS discovery plus default/valid-credential use."
        ),
        new ThreatGroup(
            "ICS-ALLANITE", "ALLANITE",
            List.of("Palmetto Fusion"),
            Set.of("T0846", "T0840", "T0859"),
            List.of("Electric utilities"),
            "https://www.dragos.com/threat/allanite/",
            "Electric-utility reconnaissance and credential harvesting — overlaps with "
                + "ICS network/host enumeration against power-sector decoys."
        ),
        new ThreatGroup(
            "ICS-KAMACITE", "KAMACITE",
            List.of("Sandworm access team"),
            Set.of("T0859", "T0812"),
            List.of("Energy", "Critical infrastructure"),
            "https://www.dragos.com/threat/kamacite/",
            "Initial-access / credential operations that have enabled ICS intrusions — "
                + "overlaps with credential brute-force and valid-account use."
        ),
        new ThreatGroup(
            "G0032", "Lazarus Group",
            List.of("HIDDEN COBRA", "Labyrinth Chollima"),
            Set.of("T0859", "T0812"),
            List.of("Energy", "Finance", "Critical infrastructure"),
            "https://attack.mitre.org/groups/G0032/",
            "Broad intrusion set with energy-sector targeting — overlaps on credential "
                + "access and valid-account reuse only (weak ICS-specific signal)."
        ),
        new ThreatGroup(
            "G0049", "OilRig",
            List.of("APT34", "Helix Kitten", "Cobalt Gypsy"),
            Set.of("T0859", "T0812"),
            List.of("Energy", "Government", "Chemical"),
            "https://attack.mitre.org/groups/G0049/",
            "Credential-driven access operations in Middle-East energy — overlaps on "
                + "credential access only (weak ICS-specific signal)."
        ),
        new ThreatGroup(
            "G0064", "APT33",
            List.of("Elfin", "HOLMIUM", "Peach Sandstorm"),
            Set.of("T0812", "T0859"),
            List.of("Aviation", "Energy", "Petrochemical"),
            "https://attack.mitre.org/groups/G0064/",
            "Password-spraying and credential access against energy/aviation — overlaps "
                + "on brute-force and valid-account use (weak ICS-specific signal)."
        ),
        new ThreatGroup(
            "ICS-WASSONITE", "WASSONITE",
            List.of("DarkSeoul-linked actor"),
            Set.of("T0846", "T0840"),
            List.of("Nuclear", "Energy", "Research"),
            "https://www.dragos.com/threat/wassonite/",
            "Reconnaissance against nuclear/energy research — overlaps with ICS discovery "
                + "and enumeration (low-specificity signal)."
        )
    );

    public List<ThreatGroup> all() {
        return GROUPS;
    }
}
