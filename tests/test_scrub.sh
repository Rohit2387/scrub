#!/bin/sh
set -e

assert_contains() {
    if ! printf '%s\n' "$1" | grep -q "$2"; then
        echo "FAIL: expected '$2' in:"
        echo "  $1"
        exit 1
    fi
}

assert_not_contains() {
    if printf '%s\n' "$1" | grep -q "$2"; then
        echo "FAIL: did NOT expect '$2' in:"
        echo "  $1"
        exit 1
    fi
}

echo "Running scrub tests..."

# 1. Bearer + deterministic hash
OUT=$(printf 'Authorization: Bearer mySuperSecretToken12345\nAuthorization: Bearer mySuperSecretToken12345\n' | ./scrub)
assert_contains "$OUT" "<REDACTED:BEARER:"
assert_not_contains "$OUT" "mySuperSecretToken12345"
L1=$(printf '%s\n' "$OUT" | sed -n '1p')
L2=$(printf '%s\n' "$OUT" | sed -n '2p')
if [ "$L1" != "$L2" ]; then
    echo "FAIL: deterministic hash mismatch: $L1 vs $L2"
    exit 1
fi

# 2. Known API key prefixes
OUT=$(printf 'aws=AKIAIOSFODNN7EXAMPLE openai=sk-proj-99887766554433221100\n' | ./scrub)
assert_contains "$OUT" "<REDACTED:AWS_KEY:"
assert_contains "$OUT" "<REDACTED:API_KEY:"

# 3. Sensitive KEY=VALUE
OUT=$(printf '{"db_password": "ProdPass#2026!"}\n' | ./scrub)
assert_contains "$OUT" "<REDACTED:SECRET:"
assert_not_contains "$OUT" "ProdPass"

# 4. Unknown high-entropy secret
OUT=$(printf 'custom_val=9xK2mP8qL5vN1zR4wB7cT0yF3jH6dG\n' | ./scrub)
assert_contains "$OUT" "<REDACTED:HIGH_ENTROPY:"
assert_not_contains "$OUT" "9xK2mP8qL5vN1zR4wB7cT0yF3jH6dG"

# 5. False positives: UUID, URL, file path should remain intact
OUT=$(printf 'id=550e8400-e29b-41d4-a716-446655440000 url=https://api.example.com/v1/users/profile path=/usr/local/bin/scrub\n' | ./scrub)
assert_contains "$OUT" "550e8400-e29b-41d4-a716-446655440000"
assert_contains "$OUT" "https://api.example.com/v1/users/profile"
assert_contains "$OUT" "/usr/local/bin/scrub"

echo "All tests passed!"
