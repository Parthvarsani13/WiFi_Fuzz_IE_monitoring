#include "wifi_mgmt_parser.h"
#include <string.h>

static inline uint16_t rd_le16(const uint8_t *p)
{
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static void parse_extension_ie(const uint8_t *val, uint8_t len, wifi_parse_result_t *out) {
    if (len < 1) {
        out->malformed_ie_count++;
        return;
    }

    uint8_t ext_id = val[0];
    // const uint8_t *ext_payload = val + 1;
    // size_t ext_len = (size_t)len - 1;

    // 802.11ax HE capabilities/operation are carried via Extension IEs.
    // We keep it minimal: detect + flag. (Deep decoding can come later.)
    switch (ext_id) {
        // Common HE-related extension IDs (we treat as "HE present")
        // Note: exact ext_id values vary across IE types; we keep detection broad.
        default:
            // Heuristic: mark HE present when we see any Extension IE.
            // If you want stricter detection later, we can narrow to known IDs.
            out->flags |= WIFI_FLAG_HAS_HE;
            break;
    }

    // Optional counter if you added ext_ie_count in the struct:
    // out->ext_ie_count++;
}

static void safe_set_ssid(wifi_parse_result_t *out, const uint8_t *val, uint8_t len)
{
    // SSID max per spec is 32; fuzzing can give any len, so clamp.
    uint8_t copy_len = len > 32 ? 32 : len;
    if (copy_len > 0)
    {
        memcpy(out->ssid, val, copy_len);
    }
    out->ssid[copy_len] = '\0';
    out->ssid_len = copy_len;
    out->flags |= WIFI_FLAG_HAS_SSID;
}

static void parse_rsn_ie(const uint8_t *val, uint8_t len, wifi_parse_result_t *out)
{
    const uint8_t *p = val;
    size_t rem = len;

    // Need at least RSN version (2)
    if (rem < 2)
    {
        out->malformed_ie_count++;
        return;
    }
    out->rsn_version = rd_le16(p);
    p += 2;
    rem -= 2;

    // Group cipher suite (4)
    if (rem < 4)
    {
        out->malformed_ie_count++;
        return;
    }
    p += 4;
    rem -= 4;

    // Pairwise cipher count (2)
    if (rem < 2)
    {
        out->malformed_ie_count++;
        return;
    }
    uint16_t pairwise = rd_le16(p);
    p += 2;
    rem -= 2;

    // Clamp counts to prevent huge loops
    if (pairwise > 32)
        pairwise = 32;

    // Pairwise cipher list: 4 * count
    size_t need = (size_t)pairwise * 4;
    if (rem < need)
    {
        out->malformed_ie_count++;
        return;
    }
    p += need;
    rem -= need;
    out->rsn_pairwise_count = (uint8_t)pairwise;

    // AKM count (2)
    if (rem < 2)
    {
        out->malformed_ie_count++;
        return;
    }
    uint16_t akm = rd_le16(p);
    p += 2;
    rem -= 2;

    if (akm > 32)
        akm = 32;

    // AKM list: 4 * count
    need = (size_t)akm * 4;
    if (rem < need)
    {
        out->malformed_ie_count++;
        return;
    }
    // (we don't decode suites yet; just validate)
    out->rsn_akm_count = (uint8_t)akm;

    // If we got here, RSN is internally consistent enough
}

wifi_parse_status_t wifi_parse_ies(const uint8_t *ies, size_t ies_len, wifi_parse_result_t *out)
{
    const uint8_t *p = ies;
    size_t rem = ies_len;

    // Guard against pathological infinite loops (should not happen with our progress logic, but good practice)
    const uint16_t kMaxIEs = 2048;

    while (rem >= 2)
    {
        if (out->ie_count >= kMaxIEs)
        {
            // Too many IEs is suspicious; stop parsing safely.
            return WIFI_PARSE_MALFORMED;
        }

        uint8_t id = p[0];
        uint8_t len = p[1];
        p += 2;
        rem -= 2;

        if (rem < len)
        {
            out->malformed_ie_count++;
            return WIFI_PARSE_MALFORMED;
        }

        const uint8_t *val = p;

        // Decode a small set of interesting IEs (MVP)
        switch (id)
        {
        case 0: // SSID
            safe_set_ssid(out, val, len);
            break;

        case 48: // RSN
            out->flags |= WIFI_FLAG_HAS_RSN;
            parse_rsn_ie(val, len, out);
            break;

        case 45: // HT Capabilities
            out->flags |= WIFI_FLAG_HAS_HT;
            break;

        case 191: // VHT Capabilities
            out->flags |= WIFI_FLAG_HAS_VHT;
            break;

        case 255: // Extension IE
            parse_extension_ie(val, len, out);
            break;

        default:
            out->unknown_ie_count++;
            break;
        }

        out->ie_count++;

        // advance
        p += len;
        rem -= len;
    }

    // If rem == 1, we have a trailing byte without length -> malformed.
    if (rem != 0)
    {
        out->malformed_ie_count++;
        return WIFI_PARSE_MALFORMED;
    }

    return WIFI_PARSE_OK;
}
