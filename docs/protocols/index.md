# Protocols

`smithd` can serve SSH, GnuPG, and `age` concurrently over separate Unix sockets, backed by PIV and OpenPGP smart card applets:

| Protocol | Socket / Client | Required Applet | Guide |
| --- | --- | --- | --- |
| **SSH** (`ssh-agent`) | `SSH_AUTH_SOCK` (`ssh`, `ssh-add`) | PIV and/or OpenPGP | [SSH](ssh.md) |
| **GnuPG** (`gpg-agent`) | `S.gpg-agent` (`gpg`, `gpg-connect-agent`) | OpenPGP | [GnuPG](gpg.md) |
| **age** | `SMITH_AGE_SOCK` (`age-plugin-smith-agent`) | PIV | [age](age.md) |

If you use both PIV and OpenPGP applets at the same time (for example, `age` on PIV together with GnuPG on OpenPGP), see [Connections & PIN Caching](../security.md) for how `smithd` handles applet switching and PIN caching.
