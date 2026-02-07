#include "wifi_mgmt_parser.h"
#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    wifi_parse_result_t r;
    (void)wifi_parse_frame(data, size, &r);
    return 0;
}