# scrub
![scrub demo](demo.gif)

A tiny, zero-dependency C11 CLI pipe that redacts secrets, API keys, JWTs, and high-entropy tokens from terminal output at wire speed—while preserving deterministic hashes so you can still debug logs.

## Example

```bash
cat error.log | scrub
```

**Before:**
```text
2026-12-19 21:55:01 INFO  Req #101 Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiZGV2In0.s9f8a7d6f5g4
2026-12-19 21:55:02 WARN  Retry    Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiZGV2In0.s9f8a7d6f5g4
2026-12-19 21:55:02 ERROR S3 upload failed: aws_id=AKIAIOSFODNN7EXAMPLE custom=9xK2mP8qL5vN1zR4wB7cT0yF3jH6dG
```

**After:**
```text
2026-12-19 21:55:01 INFO  Req #101 Authorization: Bearer <REDACTED:BEARER:7b2e>
2026-12-19 21:55:02 WARN  Retry    Authorization: Bearer <REDACTED:BEARER:7b2e>
2026-12-19 21:55:02 ERROR S3 upload failed: aws_id=<REDACTED:AWS_KEY:1c9a> custom=<REDACTED:HIGH_ENTROPY:8a41>
```

## Features
* **Zero dependencies:** Pure C11 + standard math library (`-lm`).
* **Deterministic tags:** Uses FNV-1a hashing so identical secrets map to the same 4-hex-char tag.
* **Built-in detectors:** JWTs, `Bearer` tokens, AWS/GCP/GitHub/OpenAI/Slack prefixes, and sensitive `KEY=VALUE` pairs.
* **Shannon entropy detector:** Catches unknown high-entropy secrets while ignoring UUIDs, URLs, and file paths.

## Build & Install

```bash
make
make test
sudo make install
```

## Usage

```bash
tail -f app.log | scrub
env | scrub | pbcopy
cat .env | scrub --no-hash
cat app.log | scrub --threshold 4.5
```

## License
MIT
