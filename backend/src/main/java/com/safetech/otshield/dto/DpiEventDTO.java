package com.safetech.otshield.dto;

import com.safetech.otshield.model.DpiEvent;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;

/**
 * Flat, UI-friendly projection of {@link DpiEvent}. We deliberately drop
 * {@code dpiFieldsJson} from the list endpoint to keep payload sizes small;
 * it stays available from the single-event detail endpoint.
 */
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class DpiEventDTO {

    private String id;
    private LocalDateTime eventTime;
    private String sourceIp;
    private String destinationIp;
    private Integer sourcePort;
    private Integer destinationPort;
    private String protocol;
    private String functionCode;
    private String functionName;
    private String pduKind;
    private Boolean isWrite;
    private Boolean isException;
    private String registerAddress;
    private String area;
    private String value;
    private String summary;
    /** Only populated by the detail endpoint - list endpoint leaves this null. */
    private String dpiFieldsJson;
    private String pcapSessionId;

    /**
     * List-projection constructor used by JPQL {@code SELECT new DpiEventDTO(...)}
     * so list/recent queries never read the heavy {@code dpi_fields_json} TEXT
     * column (list views don't render it). Leaves dpiFieldsJson null - identical
     * to {@code fromEntity(e, false)} but without materialising the blob.
     */
    public DpiEventDTO(String id, LocalDateTime eventTime, String sourceIp, String destinationIp,
                       Integer sourcePort, Integer destinationPort, String protocol, String functionCode,
                       String functionName, String pduKind, Boolean isWrite, Boolean isException,
                       String registerAddress, String area, String value, String summary, String pcapSessionId) {
        this.id = id;
        this.eventTime = eventTime;
        this.sourceIp = sourceIp;
        this.destinationIp = destinationIp;
        this.sourcePort = sourcePort;
        this.destinationPort = destinationPort;
        this.protocol = protocol;
        this.functionCode = functionCode;
        this.functionName = functionName;
        this.pduKind = pduKind;
        this.isWrite = isWrite;
        this.isException = isException;
        this.registerAddress = registerAddress;
        this.area = area;
        this.value = value;
        this.summary = summary;
        this.pcapSessionId = pcapSessionId;
        this.dpiFieldsJson = null;
    }

    public static DpiEventDTO fromEntity(DpiEvent e, boolean includeFieldsJson) {
        if (e == null) return null;
        return DpiEventDTO.builder()
                .id(e.getId())
                .eventTime(e.getEventTime())
                .sourceIp(e.getSourceIp())
                .destinationIp(e.getDestinationIp())
                .sourcePort(e.getSourcePort())
                .destinationPort(e.getDestinationPort())
                .protocol(e.getProtocol())
                .functionCode(e.getFunctionCode())
                .functionName(e.getFunctionName())
                .pduKind(e.getPduKind())
                .isWrite(e.getIsWrite())
                .isException(e.getIsException())
                .registerAddress(e.getRegisterAddress())
                .area(e.getArea())
                .value(e.getValue())
                .summary(e.getSummary())
                .dpiFieldsJson(includeFieldsJson ? e.getDpiFieldsJson() : null)
                .pcapSessionId(e.getPcapSessionId())
                .build();
    }
}
