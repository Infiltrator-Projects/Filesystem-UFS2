# Filesystem-UFS2

## Offline engineering handbook

The [UFS2 handbook](docs/UFS2.pdf) explores **Cylinder groups and 64-bit pointers**. Its 42 pages include a worked image, annotated source, field tables, I/O traces, recovery exercises and a linked index.

The lab pins the provider source at [811837136021](https://github.com/Infiltrator-Projects/Filesystem-UFS2/tree/8118371360219946500eff80e19d98d338d67b43). It exercises the stated geometry. The project’s qualification limits still apply.

Save the original PDF and extract the attached `workshop.zip`. With the Linux development tools listed in the lab, run these commands from the checkout root using a fresh study directory.

```sh
mkdir study
pdfdetach -save 1 -o study/workshop.zip docs/UFS2.pdf
cd study
unzip -q workshop.zip
sh run.sh
python3 construct.py empty
python3 construct.py example
cmp example.img specimen.img
```

The Python constructors use the recorded sector placements for this example. The separate compiled exercise calculates the layout through the formatter. Both work on new regular files without network access. See `START.txt` and `ORIGIN` in the attachment for prerequisites and source revisions.

## Mandatory original operating-system compatibility

**Modern implementation; original filesystem behaviour; complete native compatibility.** This is a binding engineering requirement for this provider, not a claim that qualification is already complete.

- The authoritative target is the original on-disk format and the original operating system(s) for each supported historical version and variant. Use original specifications, manuals, reference implementations and observed original-system behaviour; a modern driver or utility is an independent oracle, not a substitute for the original system.
- Media created or modified by the Common V2 provider must be recognised and usable by the original system, and original-system media must be usable by the provider. Verify bidirectional creation, reading, writing, modification, remounting and native checking/repair wherever applicable. For non-file formats, apply the equivalent native lifecycle and semantics.
- Preserve native signatures, structures, allocation rules, metadata, names, limits, feature flags, ordering, recovery semantics and variant boundaries. Implement every applicable original feature; do not invent unsupported features or silently substitute another format. Default to the original-compatible profile; later legitimate native variants must be explicitly selected where necessary.
- Better algorithms, caching, memory management, indexing, allocation and defragmentation are encouraged only when their externally observable behaviour and resulting media remain fully compatible. No private on-disk journals, reserved-field markers, proprietary extensions or modernised format semantics. Do not consume reserved space contrary to original rules.
- The production implementation remains the canonical Common V2 shared object; no kernel VFS/FUSE, external formatter or alternate production engine may substitute for it. External implementations may be used as independent test oracles only.
- Qualification must include original-system interoperability on genuine hardware or an authentic original OS running in emulation/virtualisation, including both media origins, native limits and variants, and applicable native recovery/maintenance. Record OS/version, geometry, exact source revision, operations, evidence and limitations. Modern-tool exchange, internal tests, packaging, and publication are separate evidence; none alone establishes original-system parity. Never weaken tests or report unsupported operations as successful.
- Treat any discovered incompatibility as a defect, even after a stable release. Keep implementation completion, original-system interoperability and release status distinct; explicitly record unverified scope and do not claim full compatibility before it is demonstrated.


## 1. Purpose and format scope

Unix File System UFS2, distinct from UFS1. This repository owns the format-specific implementation of `UFS2.so` for InfiltratorOS.

## 2. On-disk architecture and invariants

UFS2 superblock, cylinder-group geometry, wider inode block references and allocation maps are decoded in the appropriate native byte order. The inventory must distinguish actual host I/O errors from invalid structures and must not cache partial results.

## 3. Common V2 implementation and capabilities

The native hosted descriptor exposes CORE probe, mount/unmount, stat, list, read, create and write; VOLUME query, label retrieval and format; METADATA mode retrieval; ALLOCATION map; DEFRAG map, plan, execute, verify and recover; and a default format profile. The firmware reader remains read-only. Hosted mutation and relocation are restricted to supported native media and operation preconditions; these callbacks do not establish unrestricted writable UFS, complete journal recovery or physical-media qualification. The canonical entry point is `infiltrator_filesystem_api_v2`. Consumers must negotiate the actual profile and operation masks and use bounded, partition-relative host I/O. A source-level callback does not by itself establish that every format variant or host profile is qualified.

## 4. Integrity, mutation, allocation and recovery

Relocation preserves the boot area. The driver copies data to unallocated fragments, verifies the copies, marks the filesystem dirty, allocates both sets of fragments and switches the inode pointers. Only after the switch is durable does it release the old fragments. An interrupted operation uses the native clean flag, inode ownership, allocation bitmaps and summary counts. Recovery refuses ambiguous ownership and requires an exclusive writer.

Both endian variants require independent media tests. Fault injection must precede lazy inventory caching. Native relocation is exposed through Common V2; qualification is restricted to the supported operation/media profiles. For destructive operations, require the applicable exclusive writable host, durability contract and format-specific validation. Never silently substitute a kernel or FUSE driver or treat a rejected or unavailable operation as success. Preserve original disk-format semantics; relocation and recovery are separate from ordinary file I/O.

## 5. Build, installation and release

The target installation is `/System/Libraries/Filesystems/UFS2.so` and `/System/Resources/Manuals/Filesystems/UFS2.pdf`. The project release policy is a portable amd64 DEB and a CPU-native source-first RUN, with GitHub's automatic source archive; do not treat this policy statement as verification of the current installer payload. The release workflow is the authoritative executable build and package specification. Historical adapters and test artifacts are not additional production filesystem authorities. Native installation compiles the production target once in /Temporary, without executing filesystem tests or PGO training. Native CPU tuning and LTO remain enabled; functional qualification runs in CI.

## 6. Qualification and limitations

[Recorded qualification workflow](https://github.com/Infiltrator-Projects/Filesystem-UFS2/actions/runs/45526891311) · [Current workflows](https://github.com/Infiltrator-Projects/Filesystem-UFS2/actions?query=branch%3Amain). A successful workflow establishes the tested scope only, not complete original-format parity, physical-media crash safety, or production BOOT/kernel integration. Use disposable images for destructive qualification.

## 7. Technical references and provenance

- [Provider implementation](module/ufs_module.c)
- [Native design or source provenance](native/filesystems/ufs/LINUX-SOURCE-PROVENANCE.md)
- [Migration and source history](MIGRATION_STATUS.md)
- [Earlier compact edition drawing source](docs/UFS2.pdfstreams) and [PDF](docs/UFS2.pdf)
- [Project philosophy](docs/PHILOSOPHY.md)
- [Common ABI](https://github.com/Infiltrator-Projects/Libraries)

The original-format reference and historical migration notes describe different evidence from the current production provider. When descriptions disagree, the current exported descriptor, implementation, executable tests and exact-revision release evidence take precedence.

The [engineering reference](docs/UFS2-TECHNICAL-REFERENCE.md) adds field-level original-format guidance. The PDF and editable reference contain one integrated manual.

The offline writer supports regular-file rename, truncate and removal within the supported update profile. Release qualification exercises these operations on both installed builds with 512-byte and 4096-byte logical sectors.
