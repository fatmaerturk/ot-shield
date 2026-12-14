package com.safetech.otshield.model;

import jakarta.persistence.*;

/**
 * One durable Live-Ingestion record: a real {@code POST /api/upload/pcap} that
 * hit the analysis pipeline, with what the pipeline found. Persisting these (one
 * row per upload) keeps "Recent captures" and its counters consistent across
 * restarts and in step with the durable {@code dpi_events} - previously the feed
 * was in-memory only and reset on every restart. Protocols are stored as a small
 * comma-joined string; the list is tiny (a handful per capture).
 */
@Entity
@Table(name = "ingestion_events")
public class IngestionEvent {

    @Id
    @Column(name = "id", length = 64)
    private String id;

    /** Ingest time (epoch millis) - when the upload hit the pipeline, not pcap capture time. */
    @Column(name = "ts", nullable = false)
    private long ts;

    @Column(name = "sensor_id", length = 128)
    private String sensorId;

    @Column(name = "host", length = 255)
    private String host;

    @Column(name = "iface", length = 128)
    private String iface;

    @Column(name = "remote_ip", length = 64)
    private String remoteIp;

    @Column(name = "filename", length = 512)
    private String filename;

    @Column(name = "bytes", nullable = false)
    private long bytes;

    @Column(name = "packets", nullable = false)
    private int packets;

    @Column(name = "parsed", nullable = false)
    private boolean parsed;

    @Column(name = "new_assets", nullable = false)
    private int newAssets;

    @Column(name = "new_anomalies", nullable = false)
    private int newAnomalies;

    /** Comma-joined protocol names observed in this capture (may be null/empty). */
    @Column(name = "protocols_csv", length = 512)
    private String protocolsCsv;

    public IngestionEvent() {}

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public long getTs() { return ts; }
    public void setTs(long ts) { this.ts = ts; }
    public String getSensorId() { return sensorId; }
    public void setSensorId(String sensorId) { this.sensorId = sensorId; }
    public String getHost() { return host; }
    public void setHost(String host) { this.host = host; }
    public String getIface() { return iface; }
    public void setIface(String iface) { this.iface = iface; }
    public String getRemoteIp() { return remoteIp; }
    public void setRemoteIp(String remoteIp) { this.remoteIp = remoteIp; }
    public String getFilename() { return filename; }
    public void setFilename(String filename) { this.filename = filename; }
    public long getBytes() { return bytes; }
    public void setBytes(long bytes) { this.bytes = bytes; }
    public int getPackets() { return packets; }
    public void setPackets(int packets) { this.packets = packets; }
    public boolean isParsed() { return parsed; }
    public void setParsed(boolean parsed) { this.parsed = parsed; }
    public int getNewAssets() { return newAssets; }
    public void setNewAssets(int newAssets) { this.newAssets = newAssets; }
    public int getNewAnomalies() { return newAnomalies; }
    public void setNewAnomalies(int newAnomalies) { this.newAnomalies = newAnomalies; }
    public String getProtocolsCsv() { return protocolsCsv; }
    public void setProtocolsCsv(String protocolsCsv) { this.protocolsCsv = protocolsCsv; }
}
