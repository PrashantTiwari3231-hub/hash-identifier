# hash-identifier

A small Python CLI that identifies the likely algorithm of a hash string by
its format — length, character set, and known prefixes.

Defensive/educational tool: it only *recognises* formats. It does not crack,
brute-force, or reverse hashes. Useful when triaging logs, CTF challenges, or
forensic artifacts where you need to know what kind of hash you are looking at.

## Usage

```bash
python3 hash_identifier.py 5d41402abc4b2a76b9719d911017c592
# 5d41402abc4b2a76b9719d911017c592  ->  MD5, NTLM, MD4

python3 hash_identifier.py 2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824
# ...  ->  SHA-256, SHA3-256, BLAKE2s-256

python3 hash_identifier.py --file hashes.txt   # one hash per line
```

## Recognised formats

- Hex digests by length: MD5/NTLM (32), SHA-1 (40), SHA-224 (56),
  SHA-256 (64), SHA-384 (96), SHA-512 (128), plus SHA-3/BLAKE2 variants
- bcrypt (`$2b$...`), Argon2 (`$argon2id$...`)
- Unix shadow crypt: `$6$` SHA-512, `$5$` SHA-256, `$1$` MD5, `$y$` yescrypt
- LDAP `{SHA}` / `{SSHA}`, salted `hash:salt`, base64-encoded digests

Note: format alone cannot always distinguish algorithms with the same output
size (e.g. MD5 vs NTLM) — the tool lists all candidates.

## Tests

```bash
python3 -m unittest -q
```

No dependencies beyond the Python 3 standard library.

## Author

Prashant Tiwari — cybersecurity & digital forensics student, UPSIFS Lucknow.
