#include "wifi_mgmt_parser.h"
#include <string.h>



static inline uint16_t rd_le16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

extern wifi_parse_status_t wifi_parse_ies(const uint8_t *ies, size_t ies_len, wifi_parse_result_t *out);

static void wifi_result_init(wifi_parse_result_t *out) {
    memset(out, 0, sizeof(*out));
    out->ssid[0] = '\0';
}

static inline uint32_t rd_le32(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline size_t rt_align(size_t off, size_t align) {
    // align must be power of 2
    return (off + (align - 1)) & ~(align - 1);
}


// Radiotap "present" bit numbers (first present word)
#define RTAP_PRESENT_TSFT            0
#define RTAP_PRESENT_FLAGS           1
#define RTAP_PRESENT_RATE            2
#define RTAP_PRESENT_CHANNEL         3
#define RTAP_PRESENT_FHSS            4
#define RTAP_PRESENT_DBM_ANTSIGNAL   5
#define RTAP_PRESENT_DBM_ANTNOISE    6
#define RTAP_PRESENT_LOCK_QUALITY    7
#define RTAP_PRESENT_TX_ATTENUATION  8
#define RTAP_PRESENT_DB_TX_ATTEN     9
#define RTAP_PRESENT_DBM_TX_POWER    10
#define RTAP_PRESENT_ANTENNA         11
#define RTAP_PRESENT_DB_ANTSIGNAL    12
#define RTAP_PRESENT_DB_ANTNOISE     13
#define RTAP_PRESENT_RX_FLAGS        14

static void radiotap_extract_minimal(const uint8_t *rt, size_t rt_len, wifi_parse_result_t *out) {
    // rt points to start of radiotap header (version..)
    // We only call this after sanity checks.
    if (rt_len < 8) return;

    // Radiotap header: [ver(1)][pad(1)][len(2)][present(4)]...
    uint32_t present0 = rd_le32(rt + 4);

    // Radiotap can have extended present words if bit31 is set.
    // For MVP, we only reliably parse fields in the first present word.
    // (We still skip over extra present words to find field start.)
    size_t off = 8; // bytes consumed: ver+pad+len + first present word

    if (present0 & 0x80000000u) {
        // Skip additional present words (each 4 bytes) while extension bit is set.
        uint32_t pword = present0;
        size_t present_off = 8;
        while (pword & 0x80000000u) {
            if (present_off + 4 > rt_len) return;
            pword = rd_le32(rt + present_off);
            present_off += 4;
        }
        off = present_off;
    }

    // Now parse fields in canonical order up to RX_FLAGS (14).
    // Each field has defined alignment and size.
    // We skip fields that are present but not needed; we must advance offset correctly.

    // Helper macro: align and advance safely
    #define RT_ADVANCE(_align, _size) \
        do { \
            off = rt_align(off, (_align)); \
            if (off + (_size) > rt_len) return; \
            off += (_size); \
        } while (0)

    // TSFT (8 bytes, align 8)
    if (present0 & (1u << RTAP_PRESENT_TSFT)) {
        RT_ADVANCE(8, 8);
    }
    // Flags (1, align 1)
    if (present0 & (1u << RTAP_PRESENT_FLAGS)) {
        RT_ADVANCE(1, 1);
    }
    // Rate (1, align 1)  -- we want this
    if (present0 & (1u << RTAP_PRESENT_RATE)) {
        off = rt_align(off, 1);
        if (off + 1 > rt_len) return;
        out->rate_500kbps = rt[off];
        out->flags |= WIFI_FLAG_HAS_RATE;
        off += 1;
    }
    // Channel (4, align 2)
    if (present0 & (1u << RTAP_PRESENT_CHANNEL)) {
        RT_ADVANCE(2, 4);
    }
    // FHSS (2, align 2)
    if (present0 & (1u << RTAP_PRESENT_FHSS)) {
        RT_ADVANCE(2, 2);
    }
    // dBm Antenna Signal (1, align 1) -- we want this
    if (present0 & (1u << RTAP_PRESENT_DBM_ANTSIGNAL)) {
        off = rt_align(off, 1);
        if (off + 1 > rt_len) return;
        out->rssi_dbm = (int8_t)rt[off];
        out->flags |= WIFI_FLAG_HAS_RSSI;
        off += 1;
    }
    // dBm Antenna Noise (1, align 1)
    if (present0 & (1u << RTAP_PRESENT_DBM_ANTNOISE)) {
        RT_ADVANCE(1, 1);
    }
    // Lock quality (2, align 2)
    if (present0 & (1u << RTAP_PRESENT_LOCK_QUALITY)) {
        RT_ADVANCE(2, 2);
    }
    // TX attenuation (2, align 2)
    if (present0 & (1u << RTAP_PRESENT_TX_ATTENUATION)) {
        RT_ADVANCE(2, 2);
    }
    // dB TX attenuation (2, align 2)
    if (present0 & (1u << RTAP_PRESENT_DB_TX_ATTEN)) {
        RT_ADVANCE(2, 2);
    }
    // dBm TX power (1, align 1)
    if (present0 & (1u << RTAP_PRESENT_DBM_TX_POWER)) {
        RT_ADVANCE(1, 1);
    }
    // Antenna (1, align 1)
    if (present0 & (1u << RTAP_PRESENT_ANTENNA)) {
        RT_ADVANCE(1, 1);
    }
    // dB Antenna Signal (1, align 1)
    if (present0 & (1u << RTAP_PRESENT_DB_ANTSIGNAL)) {
        RT_ADVANCE(1, 1);
    }
    // dB Antenna Noise (1, align 1)
    if (present0 & (1u << RTAP_PRESENT_DB_ANTNOISE)) {
        RT_ADVANCE(1, 1);
    }
    // RX flags (2, align 2)
    if (present0 & (1u << RTAP_PRESENT_RX_FLAGS)) {
        RT_ADVANCE(2, 2);
    }

    #undef RT_ADVANCE
}


static wifi_parse_status_t strip_radiotap_if_present(
    const uint8_t **pbuf, size_t *plen, wifi_parse_result_t *out
) {
    const uint8_t *buf = *pbuf;
    size_t len = *plen;

    if (len < 8) { // need version,pad,len + at least 1 present word
        return WIFI_PARSE_TRUNCATED;
    }

    uint8_t ver = buf[0];
    uint8_t pad = buf[1];
    uint16_t rt_len = rd_le16(buf + 2);

    // Basic sanity
    if (!(ver == 0 && pad == 0)) {
        out->had_radiotap = 0;
        out->radiotap_len = 0;
        return WIFI_PARSE_OK;
    }

    if (rt_len < 8 || rt_len > len) {
        out->had_radiotap = 0;
        out->radiotap_len = 0;
        return WIFI_PARSE_OK;
    }

    // Present bitmap(s)
    // Radiotap has at least one 32-bit "present" word at offset 4
    uint32_t present0 = (uint32_t)buf[4] |
                        ((uint32_t)buf[5] << 8) |
                        ((uint32_t)buf[6] << 16) |
                        ((uint32_t)buf[7] << 24);

    if (present0 == 0) {
        out->had_radiotap = 0;
        out->radiotap_len = 0;
        return WIFI_PARSE_OK;
    }

    // If bit31 set, there is at least one more present word.
    if (present0 & 0x80000000u) {
        if (rt_len < 12) { // need another 32-bit present
            out->had_radiotap = 0;
            out->radiotap_len = 0;
            return WIFI_PARSE_OK;
        }
        // optional: could validate present1 too, but not needed for our goal
    }

    out->had_radiotap = 1;
    out->radiotap_len = rt_len;

    // Extract RSSI + legacy rate (best-effort)
    radiotap_extract_minimal(buf, rt_len, out);

    *pbuf = buf + rt_len;
    *plen = len - rt_len;
    return WIFI_PARSE_OK;
}


wifi_parse_status_t wifi_parse_frame(const uint8_t *buf, size_t len, wifi_parse_result_t *out) {
    if (!buf || !out) {
        return WIFI_PARSE_MALFORMED;
    }

    wifi_result_init(out);

    // Step 1: strip radiotap if present
    wifi_parse_status_t st = strip_radiotap_if_present(&buf, &len, out);
    if (st != WIFI_PARSE_OK) return st;

    // Step 2: parse minimal 802.11 mgmt header
    // Mgmt header is 24 bytes (no QoS, no HT control, etc.)
    if (len < 24) {
        return WIFI_PARSE_TRUNCATED;
    }

    const uint8_t *p = buf;
    size_t rem = len;

    // Frame Control: 2 bytes little-endian
    uint16_t fc = rd_le16(p);
    p += 2; rem -= 2;

    // type is bits 2..3, subtype is bits 4..7 in FC low byte
    uint8_t type = (uint8_t)((fc >> 2) & 0x3);
    uint8_t subtype = (uint8_t)((fc >> 4) & 0xF);
    out->mgmt_subtype = subtype;

    // We only handle mgmt frames (type==0)
    if (type != 0) {
        return WIFI_PARSE_UNSUPPORTED;
    }

    // Skip duration (2) + addr1(6)+addr2(6)+addr3(6)+seqctl(2) = 22 bytes
    // We already consumed 2, total header 24 => skip 22.
    if (rem < 22) return WIFI_PARSE_TRUNCATED;
    p += 22; rem -= 22;

    // Step 3: locate IE blob depending on subtype (fixed parameters vary)
    size_t fixed_len = 0;
switch (subtype) {
    case 8:  // Beacon
    case 5:  // Probe Response
        fixed_len = 12;
        break;

    case 4:  // Probe Request
        fixed_len = 0;
        break;

    case 0:  // Assoc Req
        fixed_len = 4;
        break;

    case 1:  // Assoc Resp
        fixed_len = 6;
        break;

    case 2:  // Reassoc Req
        fixed_len = 10;
        break;

    case 3:  // Reassoc Resp
        fixed_len = 6;
        break;

    case 11: // Authentication
        fixed_len = 6;
        break;

    case 10: // Disassociation
    case 12: // Deauthentication
        fixed_len = 2;
        break;

    default:
        return WIFI_PARSE_UNSUPPORTED;
}


    if (rem < fixed_len) {
        return WIFI_PARSE_TRUNCATED;
    }

    const uint8_t *ies = p + fixed_len;
    size_t ies_len = rem - fixed_len;

    // Step 4: parse IEs
    return wifi_parse_ies(ies, ies_len, out);
}
