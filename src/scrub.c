#include <ctype.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LINE_BUF_SIZE 65536
#define DEFAULT_ENTROPY_THRESHOLD 4.2
#define MIN_ENTROPY_LEN 20

static bool g_use_hash = true;
static bool g_use_entropy = true;
static double g_entropy_threshold = DEFAULT_ENTROPY_THRESHOLD;

/* 32-bit FNV-1a folded to 16-bit for compact, deterministic 4-hex-char tags */
static uint16_t hash_token(const char *s, size_t len) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < len; i++) {
        h ^= (unsigned char)s[i];
        h *= 16777619u;
    }
    return (uint16_t)(h ^ (h >> 16));
}

static void print_redacted(const char *label, const char *tok, size_t len) {
    if (g_use_hash) {
        printf("<REDACTED:%s:%04x>", label, hash_token(tok, len));
    } else {
        printf("<REDACTED:%s>", label);
    }
}

static bool is_b64url(char c) {
    return isalnum((unsigned char)c) || c == '-' || c == '_';
}

static bool is_tok_char(char c) {
    return isalnum((unsigned char)c) || c == '-' || c == '_' || c == '.' ||
           c == '+' || c == '/' || c == '=';
}

static bool is_entropy_body_char(char c) {
    return isalnum((unsigned char)c) || c == '-' || c == '_' || c == '.' ||
           c == '+' || c == '/';
}

static bool is_key_char(char c) {
    return isalnum((unsigned char)c) || c == '_' || c == '-';
}

static bool starts_with_ci(const char *s, const char *prefix) {
    while (*prefix) {
        if (tolower((unsigned char)*s) != tolower((unsigned char)*prefix))
            return false;
        s++;
        prefix++;
    }
    return true;
}

static bool contains_ci(const char *s, size_t len, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen > len) return false;
    for (size_t i = 0; i <= len - nlen; i++) {
        size_t j = 0;
        while (j < nlen &&
               tolower((unsigned char)s[i + j]) == tolower((unsigned char)needle[j])) {
            j++;
        }
        if (j == nlen) return true;
    }
    return false;
}

/* Compute Shannon entropy in bits per character */
static double shannon_entropy(const char *s, size_t len) {
    if (len == 0) return 0.0;
    size_t freq[256] = {0};
    for (size_t i = 0; i < len; i++) {
        freq[(unsigned char)s[i]]++;
    }
    double entropy = 0.0;
    double dlen = (double)len;
    for (int i = 0; i < 256; i++) {
        if (freq[i] > 0) {
            double p = (double)freq[i] / dlen;
            entropy -= p * log2(p);
        }
    }
    return entropy;
}

/* Check if token is a standard UUID: 8-4-4-4-12 hex */
static bool is_uuid(const char *s, size_t len) {
    if (len != 36) return false;
    for (size_t i = 0; i < 36; i++) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (s[i] != '-') return false;
        } else {
            if (!isxdigit((unsigned char)s[i])) return false;
        }
    }
    return true;
}

/* Filter out common false positives before applying entropy redaction */
static bool is_likely_benign_token(const char *s, size_t len) {
    /* 1. Standard UUIDs */
    if (is_uuid(s, len)) return true;

    /* 2. URLs or file paths (contains "://" or starts with '/' or has 2+ slashes) */
    if (contains_ci(s, len, "://")) return true;
    if (s[0] == '/') return true;
    int slashes = 0;
    int dots = 0;
    bool has_upper = false, has_lower = false, has_digit = false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '/') slashes++;
        if (c == '.') dots++;
        if (isupper(c)) has_upper = true;
        if (islower(c)) has_lower = true;
        if (isdigit(c)) has_digit = true;
    }
    if (slashes >= 2) return true;
    /* Domain names / dotted package paths like com.example.service.Handler */
    if (dots >= 2 && !has_digit) return true;

    /* 3. Require character class diversity (at least 2 of: upper, lower, digit) */
    int classes = (has_upper ? 1 : 0) + (has_lower ? 1 : 0) + (has_digit ? 1 : 0);
    if (classes < 2) return true;

    return false;
}

/* Match JWT: eyJ<b64>.<b64>.<b64> */
static size_t match_jwt(const char *s) {
    if (strncmp(s, "eyJ", 3) != 0) return 0;
    size_t i = 3;
    int dots = 0;
    size_t seg_len = 3;

    while (s[i]) {
        if (is_b64url(s[i])) {
            seg_len++;
        } else if (s[i] == '.' && seg_len > 0 && dots < 2) {
            dots++;
            seg_len = 0;
        } else {
            break;
        }
        i++;
    }
    return (dots == 2 && seg_len >= 6) ? i : 0;
}

/* Match known high-confidence API key prefixes */
static size_t match_api_prefix(const char *s, const char **out_label) {
    static const struct {
        const char *prefix;
        const char *label;
        size_t min_len;
    } rules[] = {
        {"github_pat_", "GH_TOKEN", 25},
        {"ghp_",        "GH_TOKEN", 20},
        {"gho_",        "GH_TOKEN", 20},
        {"sk-",         "API_KEY",  20},
        {"AKIA",        "AWS_KEY",  16},
        {"AIza",        "GCP_KEY",  30},
        {"xoxb-",       "SLACK",    20},
        {"xoxp-",       "SLACK",    20},
    };

    for (size_t r = 0; r < sizeof(rules) / sizeof(rules[0]); r++) {
        size_t plen = strlen(rules[r].prefix);
        if (strncmp(s, rules[r].prefix, plen) == 0) {
            size_t len = plen;
            while (is_tok_char(s[len])) len++;
            if (len >= rules[r].min_len) {
                *out_label = rules[r].label;
                return len;
            }
        }
    }
    return 0;
}

static bool is_sensitive_key(const char *key, size_t len) {
    static const char *keywords[] = {
        "secret", "token", "password", "passwd", "api_key", "apikey", "private_key"
    };
    for (size_t i = 0; i < sizeof(keywords) / sizeof(keywords[0]); i++) {
        if (contains_ci(key, len, keywords[i])) return true;
    }
    return false;
}

static void scrub_line(const char *line) {
    size_t i = 0;
    size_t n = strlen(line);

    while (i < n) {
        bool at_boundary = (i == 0 || !is_key_char(line[i - 1]));

        /* 1. Bearer <token> */
        if (at_boundary && starts_with_ci(line + i, "Bearer ")) {
            fwrite(line + i, 1, 7, stdout);
            i += 7;
            size_t start = i;
            while (i < n && is_tok_char(line[i])) i++;
            if (i - start >= 8) {
                print_redacted("BEARER", line + start, i - start);
            } else {
                fwrite(line + start, 1, i - start, stdout);
            }
            continue;
        }

        /* 2. JWT */
        if (at_boundary && line[i] == 'e') {
            size_t jlen = match_jwt(line + i);
            if (jlen > 0) {
                print_redacted("JWT", line + i, jlen);
                i += jlen;
                continue;
            }
        }

        /* 3. Known API key prefixes */
        if (at_boundary) {
            const char *label = NULL;
            size_t alen = match_api_prefix(line + i, &label);
            if (alen > 0) {
                print_redacted(label, line + i, alen);
                i += alen;
                continue;
            }
        }

        /* 4. Sensitive KEY=VALUE or KEY: VALUE */
        if (at_boundary && is_key_char(line[i])) {
            size_t kstart = i;
            size_t k = i;
            while (k < n && is_key_char(line[k])) k++;
            size_t klen = k - kstart;

            size_t sep = k;
            if (sep < n && (line[sep] == '"' || line[sep] == '\'')) sep++;
            while (sep < n && line[sep] == ' ') sep++;

            if (sep < n && (line[sep] == '=' || line[sep] == ':') &&
                is_sensitive_key(line + kstart, klen)) {
                size_t val = sep + 1;
                while (val < n && (line[val] == ' ' || line[val] == '\t')) val++;

                char quote = 0;
                if (val < n && (line[val] == '"' || line[val] == '\'')) {
                    quote = line[val++];
                }

                size_t vstart = val;
                if (quote) {
                    while (val < n && line[val] != quote && line[val] != '\n') val++;
                } else {
                    while (val < n && !isspace((unsigned char)line[val]) &&
                           line[val] != ',' && line[val] != ';') {
                        val++;
                    }
                }

                if (val - vstart >= 4) {
                    fwrite(line + kstart, 1, vstart - kstart, stdout);
                    print_redacted("SECRET", line + vstart, val - vstart);
                    if (quote && val < n && line[val] == quote) {
                        putchar(quote);
                        val++;
                    }
                    i = val;
                    continue;
                }
            }
        }

        /* 5. High-entropy unknown secret fallback */
	        /* 5. High-entropy unknown secret fallback */
        if (g_use_entropy && at_boundary && is_entropy_body_char(line[i])) {
            size_t start = i;
            while (i < n && is_entropy_body_char(line[i])) i++;
            /* Include trailing base64 '=' padding only if it ends the token */
            size_t pad = i;
            while (pad < n && line[pad] == '=') pad++;
            if (pad > i && (pad == n || !is_entropy_body_char(line[pad]))) {
                i = pad;
            }
            size_t tlen = i - start;

            if (tlen >= MIN_ENTROPY_LEN &&
                !is_likely_benign_token(line + start, tlen) &&
                shannon_entropy(line + start, tlen) >= g_entropy_threshold) {
                print_redacted("HIGH_ENTROPY", line + start, tlen);
            } else {
                fwrite(line + start, 1, tlen, stdout);
            }
            continue;
        
}

        putchar(line[i++]);
    }
}

static void print_help(void) {
    fprintf(stderr,
            "Usage: scrub [OPTIONS]\n"
            "Streams stdin to stdout, redacting tokens, API keys, and high-entropy secrets.\n\n"
            "Options:\n"
            "  --no-hash            Omit deterministic 4-char hash suffix\n"
            "  --no-entropy         Disable Shannon entropy secret detection\n"
            "  --threshold <float>  Set entropy threshold (default: %.1f)\n"
            "  -h, --help           Show this help message\n",
            DEFAULT_ENTROPY_THRESHOLD);
}

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--no-hash") == 0) {
            g_use_hash = false;
        } else if (strcmp(argv[i], "--no-entropy") == 0) {
            g_use_entropy = false;
        } else if (strcmp(argv[i], "--threshold") == 0 && i + 1 < argc) {
            g_entropy_threshold = atof(argv[++i]);
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_help();
            return 0;
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            return 1;
        }
    }

    static char buf[LINE_BUF_SIZE];
    while (fgets(buf, sizeof(buf), stdin) != NULL) {
        scrub_line(buf);
    }
    return 0;
}
