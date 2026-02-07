#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#include "wifi_mgmt_parser.h"

// Map subtype number to name (mgmt type only)
static const char *mgmt_subtype_name(uint8_t st) {
    switch (st) {
        case 0:  return "Association Request";
        case 1:  return "Association Response";
        case 2:  return "Reassociation Request";
        case 3:  return "Reassociation Response";
        case 4:  return "Probe Request";
        case 5:  return "Probe Response";
        case 8:  return "Beacon";
        case 10: return "Disassociation";
        case 11: return "Authentication";
        case 12: return "Deauthentication";
        default: return "Unknown/Unsupported";
    }
}

static void print_flags(uint32_t flags) {
    int first = 1;
    #define PF(_bit, _name) \
        do { \
            if (flags & (_bit)) { \
                if (!first) printf(" "); \
                printf("%s", (_name)); \
                first = 0; \
            } \
        } while (0)

    PF(WIFI_FLAG_HAS_SSID, "SSID");
    PF(WIFI_FLAG_HAS_RSN,  "RSN");
    PF(WIFI_FLAG_HAS_HT,   "HT");
    PF(WIFI_FLAG_HAS_VHT,  "VHT");
    PF(WIFI_FLAG_HAS_HE,   "HE");
    PF(WIFI_FLAG_HAS_RSSI, "RSSI");
    PF(WIFI_FLAG_HAS_RATE, "RATE");

    #undef PF

    if (first) printf("(none)");
}

static uint8_t *read_file(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;

    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long sz = ftell(f);
    if (sz < 0) { fclose(f); return NULL; }
    if (fseek(f, 0, SEEK_SET) != 0) { fclose(f); return NULL; }

    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
    if (!buf) { fclose(f); return NULL; }

    size_t n = fread(buf, 1, (size_t)sz, f);
    fclose(f);

    if (n != (size_t)sz) { free(buf); return NULL; }
    *out_len = n;
    return buf;
}

static const char *status_name(wifi_parse_status_t st) {
    switch (st) {
        case WIFI_PARSE_OK:          return "OK";
        case WIFI_PARSE_TRUNCATED:   return "TRUNCATED";
        case WIFI_PARSE_UNSUPPORTED: return "UNSUPPORTED";
        case WIFI_PARSE_MALFORMED:   return "MALFORMED";
        default:                     return "UNKNOWN";
    }
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <frame.bin>\n", argv[0]);
        return 2;
    }

    size_t len = 0;
    uint8_t *buf = read_file(argv[1], &len);
    if (!buf) {
        fprintf(stderr, "Failed to read file: %s\n", argv[1]);
        return 1;
    }

    wifi_parse_result_t r;
    wifi_parse_status_t st = wifi_parse_frame(buf, len, &r);

    printf("file: %s\n", argv[1]);
    printf("size: %zu bytes\n", len);
    printf("status: %s\n", status_name(st));

    printf("radiotap: %s", r.had_radiotap ? "yes" : "no");
    if (r.had_radiotap) printf(" (len=%u)", r.radiotap_len);
    printf("\n");

    printf("mgmt_subtype: %u (%s)\n", r.mgmt_subtype, mgmt_subtype_name(r.mgmt_subtype));

    if (r.flags & WIFI_FLAG_HAS_SSID) {
        printf("ssid: \"%s\" (len=%u)\n", r.ssid, r.ssid_len);
    } else {
        printf("ssid: (not present)\n");
    }

    printf("flags: ");
    print_flags(r.flags);
    printf("\n");

    printf("ie_count: %u  unknown_ie: %u  malformed_ie: %u\n",
           r.ie_count, r.unknown_ie_count, r.malformed_ie_count);

    if (r.flags & WIFI_FLAG_HAS_RSN) {
        printf("rsn: version=%u pairwise_count=%u akm_count=%u\n",
               r.rsn_version, r.rsn_pairwise_count, r.rsn_akm_count);
    }

    if (r.flags & WIFI_FLAG_HAS_RSSI) {
        printf("rssi_dbm: %d dBm\n", (int)r.rssi_dbm);
    }
    if (r.flags & WIFI_FLAG_HAS_RATE) {
        double mbps = (double)r.rate_500kbps * 0.5;
        printf("rate: %u (500kbps units) => %.1f Mbps\n", r.rate_500kbps, mbps);
    }

    free(buf);
    return 0;
}
