## Turning it off in one repository

To skip the check in a single repository, run:

    git config secretguard.enabled false

`--staged` and `--hook` then exit 0 at once and print one line to stderr:
`secret-guard: off in this repository (git config secretguard.enabled false)`.

Only an explicit `false` turns it off. If the value is unset, `true`, or invalid, the check stays on.
`--history` and `--all` ignore the switch, because you run them by hand.

To turn it on again:

    git config --unset secretguard.enabled
