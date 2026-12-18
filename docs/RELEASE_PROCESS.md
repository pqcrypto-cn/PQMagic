# Release process

`main` is the development branch. Finish the 1.1.0 source, notices, documentation
and reports before creating or updating `release`. No release branch or tag is
created by the preparation work.

At freeze, create or fast-forward `release` from the reviewed main commit.
Restrict stabilization to release fixes and merge these fixes back into main.
After acceptance, create an immutable annotated `v1.1.0` tag on the tested
release commit. Future patch
releases can advance release while main develops new features. Before promoting
a new feature release, integrate release fixes into main and review the new
main snapshot for promotion. A single release branch supports one active stable
line; parallel old-version support needs additional maintenance branches.

Use project version 1.1.0 separately from the existing `PQMAGIC_VERSION=std`
implementation selector. Increase ABI major when incompatible changes require
it. Install libraries through CMake targets so versioned files and symlinks
travel together. Verify SONAME and an installed consumer before publication.

Attach the four-dimensional report, raw result logs and artifact hashes to the
release. Do not mark pending checks as successful. Preserve third-party notices
in source and distribution archives. Repository synchronization is outside the
current preparation task.
