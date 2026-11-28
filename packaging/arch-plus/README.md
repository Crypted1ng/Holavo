# AUR packages (ZapFast Plus)

Three AUR recipes are kept here, ready to copy into their AUR repositories:

| Directory | AUR package | Source |
| --- | --- | --- |
| `zapfast-plus/` | `zapfast-plus` | release tag, built from source |
| `zapfast-plus-bin/` | `zapfast-plus-bin` | prebuilt release archive |
| `zapfast-plus-git/` | `zapfast-plus-git` | `main` branch, built from source |

Every recipe installs the `zapfast` binary, launcher entry, icon and state
folder, so all three conflict with the upstream `zapfast`, `zapfast-bin` and
`zapfast-git` packages and with each other.

## Updating a release

1. Set `pkgver` in the recipes (and `pkgrel=1`).
2. Hash the tagged source archive:

   ```sh
   curl -L -o zapfast-plus.tar.gz \
     "https://github.com/lucasapolinarioo/zapfast-plus/archive/refs/tags/vX.Y.Z.tar.gz"
   sha256sum zapfast-plus.tar.gz
   ```

   Put that hash in `zapfast-plus/PKGBUILD`. `zapfast-plus-bin` takes the
   `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu` hashes from the
   release's `checksums.txt`. `zapfast-plus-git` needs no hash.
3. Regenerate the metadata and lint the recipe:

   ```sh
   cd packaging/arch-plus/zapfast-plus
   makepkg --printsrcinfo > .SRCINFO
   namcap PKGBUILD
   ```

   Repeat in the other two directories. Build once in a clean chroot before
   publishing (`makepkg -f` or `devtools`' `extra-x86_64-build`).

## Publishing to the AUR

The AUR makes a package repository on the first push to
`ssh://aur@aur.archlinux.org/<pkgname>.git`. It accepts only `PKGBUILD`,
the `.install` file it names, and `.SRCINFO`; the recipes here are the source
of truth and are copied in.

```sh
# Once per package, in a scratch directory:
git clone ssh://aur@aur.archlinux.org/zapfast-plus.git
cp packaging/arch-plus/zapfast-plus/{PKGBUILD,zapfast-plus.install,.SRCINFO} \
  zapfast-plus/
cd zapfast-plus
git add PKGBUILD zapfast-plus.install .SRCINFO
git commit -m "zapfast-plus 0.23.0-1"
git push
```

Repeat with `zapfast-plus-bin` and `zapfast-plus-git`. After the first push,
updates are the same copy, commit and push. Order the commit message as
`<pkgname> <pkgver>-<pkgrel>` so AUR notifications name the version.

The `-git` package's version comes from `git describe`, so its `.SRCINFO`
`pkgver` only needs regenerating when the recipe changes.

AUR submission needs an account with the maintainer's public SSH key
registered. The key in this workspace is `~/.ssh/aur`.
