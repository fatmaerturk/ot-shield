package com.safetech.otshield.repository;

import com.safetech.otshield.model.IngestionEvent;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

/**
 * Durable store for the Live-Ingestion feed. One row per {@code /api/upload/pcap}.
 * Reads are always newest-first; the monitor service bounds/aggregates in Java.
 */
public interface IngestionEventRepository extends JpaRepository<IngestionEvent, String> {

    /** Newest-first, bounded by the Pageable (used when no time window is set). */
    List<IngestionEvent> findByOrderByTsDesc(Pageable pageable);

    /** Newest-first, only events at or after the cutoff (the selected window). */
    List<IngestionEvent> findByTsGreaterThanEqualOrderByTsDesc(long ts);
}
