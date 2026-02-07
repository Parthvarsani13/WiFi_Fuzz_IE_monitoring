#ifndef WIFI_MGMT_PARSER_H
#define WIFI_MGMT_PARSER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    WIFI_PARSE_OK = 0,
    WIFI_PARSE_UNSUPPORTED,
    WIFI_PARSE_TRUNCATED,
    WIFI_PARSE_MALFORMED
} wifi_parse_status_t;

enum {
    WIFI_FLAG_HAS_SSID = 1u << 0,
    WIFI_FLAG_HAS_RSN  = 1u << 1,
    WIFI_FLAG_HAS_HT   = 1u << 2,
    WIFI_FLAG_HAS_VHT  = 1u << 3,
    WIFI_FLAG_HAS_HE   = 1u << 4,
    WIFI_FLAG_HAS_RSSI = 1u << 5,
    WIFI_FLAG_HAS_RATE = 1u << 6,
};

typedef struct {
    // 802.11 mgmt subtype (0..15). Beacon is 8.
    uint8_t mgmt_subtype;

    // Counters for observability and sanity checks
    uint16_t ie_count;
    uint16_t malformed_ie_count;
    uint16_t unknown_ie_count;

    // Flags for presence of interesting IEs
    uint32_t flags;

    // SSID (truncated), always NUL-terminated
    char ssid[33];
    uint8_t ssid_len;

    // Optional: record radiotap stripping outcome
    uint8_t had_radiotap;
    uint16_t radiotap_len;

    // RSN (WPA2) minimal decoded fields (optional, fuzz-friendly)
    uint16_t rsn_version;
    uint8_t  rsn_pairwise_count;
    uint8_t  rsn_akm_count;

    uint8_t ext_ie_count;

    // Radiotap extracted metadata (if present)
    int8_t  rssi_dbm;         // dBm antenna signal
    uint8_t rate_500kbps;     // legacy rate units of 500 kbps (e.g., 12 => 6 Mbps)



} wifi_parse_result_t;

// Main API: parse a single frame (may include radiotap).
wifi_parse_status_t wifi_parse_frame(const uint8_t *buf, size_t len, wifi_parse_result_t *out);

#ifdef __cplusplus
}
#endif

#endif // WIFI_MGMT_PARSER_H
