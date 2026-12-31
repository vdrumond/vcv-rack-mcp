#include "core/canonical.hpp"
#include "core/crypto.hpp"

#include <cmath>
#include <cstdlib>
#include <cstring>
#include <jansson.h>

namespace rackmcp {

std::string canonicalDumps(const json_t* value) {
    if (!value)
        return std::string();
    char* s = json_dumps(value, JSON_COMPACT | JSON_SORT_KEYS | JSON_ENCODE_ANY | JSON_REAL_PRECISION(17));
    if (!s)
        return std::string();
    std::string out(s);
    free(s);
    return out;
}

std::string canonicalFingerprint(const json_t* value) {
    return sha256Hex(canonicalDumps(value));
}

static bool stringEquals(const json_t* value, const char* expected) {
    const char* actual = json_string_value(value);
    return actual && json_string_length(value) == strlen(expected) &&
           strcmp(actual, expected) == 0;
}

static void removeSurgeRuntimeValue(json_t* params, size_t index) {
    json_t* param = json_array_get(params, index);
    json_t* savedIndex = json_object_get(param, "index");
    json_t* valtype = json_object_get(param, "valtype");
    if (json_is_integer(savedIndex) && json_integer_value(savedIndex) == static_cast<json_int_t>(index) &&
        json_is_integer(valtype) && json_integer_value(valtype) == 2 &&
        json_is_real(json_object_get(param, "val_f"))) {
        json_object_del(param, "val_f");
    }
}

std::string patchConcurrencyFingerprint(const json_t* patch) {
    json_t* copy = json_deep_copy(patch);
    if (!copy)
        return canonicalFingerprint(patch);

    // Surge XT 2.2.9.0 writes these modulated oscillator values in VCO.h,
    // but never reads them. Preserve other models, versions and fields.
    json_t* modules = json_object_get(copy, "modules");
    for (size_t i = 0; i < json_array_size(modules); ++i) {
        json_t* module = json_array_get(modules, i);
        if (!stringEquals(json_object_get(module, "plugin"), "SurgeXTRack") ||
            !stringEquals(json_object_get(module, "version"), "2.2.9.0")) {
            continue;
        }
        const json_t* model = json_object_get(module, "model");
        const bool modern = stringEquals(model, "SurgeXTOSCModern");
        if (!modern && !stringEquals(model, "SurgeXTOSCFM2"))
            continue;

        json_t* data = json_object_get(module, "data");
        json_t* specific = json_object_get(data, "modulespecific");
        json_t* params = json_object_get(specific, "paramNatural");
        removeSurgeRuntimeValue(params, 0);
        if (modern)
            removeSurgeRuntimeValue(params, 2);
    }

    std::string fingerprint = canonicalFingerprint(copy);
    json_decref(copy);
    return fingerprint;
}

static bool checkRec(const json_t* value, int depth, int maxDepth, long& nodes, long maxNodes,
                     size_t maxStringBytes) {
    if (depth > maxDepth)
        return false;
    if (++nodes > maxNodes)
        return false;
    switch (json_typeof(value)) {
        case JSON_OBJECT: {
            const char* key;
            json_t* child;
            void* iter = json_object_iter((json_t*) value);
            while (iter) {
                key = json_object_iter_key(iter);
                child = json_object_iter_value(iter);
                if (strlen(key) > maxStringBytes)
                    return false;
                if (!checkRec(child, depth + 1, maxDepth, nodes, maxNodes, maxStringBytes))
                    return false;
                iter = json_object_iter_next((json_t*) value, iter);
            }
            return true;
        }
        case JSON_ARRAY: {
            size_t n = json_array_size(value);
            for (size_t i = 0; i < n; i++) {
                if (!checkRec(json_array_get(value, i), depth + 1, maxDepth, nodes, maxNodes,
                              maxStringBytes))
                    return false;
            }
            return true;
        }
        case JSON_STRING:
            return json_string_length(value) <= maxStringBytes;
        case JSON_REAL:
            return std::isfinite(json_real_value(value));
        default:
            return true;
    }
}

bool checkJsonLimits(const json_t* value, int maxDepth, long maxNodes, size_t maxStringBytes) {
    if (!value)
        return false;
    long nodes = 0;
    return checkRec(value, 1, maxDepth, nodes, maxNodes, maxStringBytes);
}

void truncateUtf8(std::string& s, size_t maxBytes) {
    if (s.size() <= maxBytes)
        return;
    size_t end = maxBytes;
    // Walk back over continuation bytes (10xxxxxx) to the lead byte of the
    // character straddling the cut, then drop that character entirely.
    while (end > 0 && ((unsigned char) s[end] & 0xC0) == 0x80)
        end--;
    s.resize(end);
}

} // namespace rackmcp
