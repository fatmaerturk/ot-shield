package com.safetech.otshield.dto.threatintel;

import lombok.Data;
import java.util.List;

/** One page of the attacker roll-up, so the client never pulls all ~3k at once. */
@Data
public class AttackerPageDTO {
    private List<AttackerIntelSummaryDTO> items;
    private long total;   // total attackers matching the (optional) filters
    private int page;     // 0-based
    private int size;
}
