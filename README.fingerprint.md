<!-- Where it goes: in README.md, in the section about false positives and the allow file
(.git/info/secret-guard-allow). Put it first, before the "<path> | <rule> | <reason>" form. -->

### Allow one exact value (fingerprint)

Every finding ends with a fingerprint:

```
config.py:12  [stripe-key]  fp:3f9a1c0b7d2e4a61
```

To accept this one value, add a line to `.git/info/secret-guard-allow`:

```
fp:3f9a1c0b7d2e4a61 | test key from the Stripe docs
```

The entry matches that value only. It works in any file and for any rule. A different secret added to the same file is still blocked.

The fingerprint is the first 16 hex characters of HMAC-SHA256 over the value. The key is 32 random bytes in `.git/info/secret-guard-key`. The scanner creates it on first use with mode 0600. Linked worktrees share it. It is never printed. Nobody can recover the value from a fingerprint.

For a sensitive file name or a secret in a file name, the fingerprinted value is the path.

If the key file cannot be created, for example in a read-only `.git`, fingerprints are left out and `fp:` entries are ignored. The scan still runs.

The older form `<path> | <rule> | <reason>` still works. It silences that rule for the whole file, so use it only when the file will never hold a real secret.
