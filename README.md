# Sillage Extension Store

Official Ed25519-signed extension catalog, revocation feed, and static web portal for [Sillage](https://github.com/brio-labs/sillage).

**Live Store:** https://brio-labs.github.io/sillage-store/

## Endpoints

| Endpoint | Purpose | Verification |
| --- | --- | --- |
| `v1/index.json` | Signed extension catalog (`sillage-marketplace-v1`, ≤ 256 KiB) | Ed25519 root key + monotonic `epoch` |
| `v1/revocations.json` | Signed revocation feed (`sillage-revocation-v1`, ≤ 64 KiB) | Ed25519 root key + monotonic `epoch` |
| `v1/root.pub` | Pinned Store root Ed25519 public key (hex) | Compiled into Sillage |
| `v1/packages/*.sillage-plugin` | Signed portable Sillage packages | SHA-256 + publisher Ed25519 key + monotonic `sequence` |

## Security Model

- **Zero dynamic backend**: Hosted statically on GitHub Pages over HTTPS with cryptographic verification on the client.
- **Fail-closed client verification**: Sillage verifies the Store root signature, monotonic epochs, revocation list, package SHA-256, and publisher Ed25519 signature before opening the standard permission review screen.
- **No silent installs or permission escalation**: Every install or update goes through Sillage's `Install::review` security gate.

## Submitting an Extension

1. Build, pack, and sign your extension with `sillage-plugin`:
   ```sh
   sillage-plugin pack my-ext my-ext.unsigned.sillage-plugin
   sillage-plugin sign --sequence 1 my-ext.unsigned.sillage-plugin packages/my-ext-1.sillage-plugin < publisher.pk8
   ```
2. Add your metadata entry to `catalog/extensions.json` and increment `epoch`.
3. Validate locally:
   ```sh
   node scripts/build-store.mjs --check-only
   ```
4. Open a Pull Request. CI validates the catalog and package format; on merge to `main`, GitHub Actions signs `v1/index.json` and `v1/revocations.json` and deploys to GitHub Pages.
