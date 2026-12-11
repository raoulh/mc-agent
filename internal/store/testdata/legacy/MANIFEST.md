# Legacy fixtures

TEST KEYS, NEVER REUSE. The private keys in `keys/` are published test material.

Reference data produced by the ORIGINAL mc-agent code (commit 30e78a7) before any
modernisation. They must never be regenerated with the new code: they define the
byte-for-byte format already stored in users' Mooltipass devices.

## Provenance

- source commit: 30e78a7 (go.mod untouched: x/crypto v0.0.0-20201221181555-eec23a3978ad)
- generated with: go1.27.4-X:nodwarf5
- regeneration (original code only, from the repository root):

  `MC_GEN_LEGACY_FIXTURES=1 go test -count=1 -run '^TestGenerateLegacyFixtures$' .`

- keys/: rsa, ecdsa, ed25519 by `ssh-keygen -t <type> [-b <bits>] -N "" -C <comment>` (OpenSSH 10.6,
  default OpenSSH private key format); dsa-1024 generated in Go (`crypto/dsa`, L1024N160),
  PEM "DSA PRIVATE KEY" in the layout of `pemBlockForKey` (OpenSSH 10.6 cannot generate DSA).
  No passphrase. Keys are inputs, not regenerated.

## What each directory holds

- `blobs/<name>.bin`: output of `McKey{PrivateKey, Comment}.ToBlob()` (agent ADD_IDENTITY message).
- `node_data/<name>.b64`: `node_data` sent by `McSetKeys` for that single key.
- `node_data/all.b64`: same for all keys, in the order below.
- `node_data/empty.b64`: `node_data` sent by `McSetKeys(SshAgent{}.ToMcKeys())`
  (what `delete --all` sends). It is NOT empty: gob of a nil `McBinKeys` is a non-empty
  payload, so Moolticute's "node_data is empty" check does not trigger.
- `golden/cli_list_all.json`: stdout of `doCliAction("list", 0, nil)` served all.b64.
- `golden/cli_list_empty.json`: same, served empty.b64.
- `golden/public_all.txt`, `public_l_all.txt`, `private_all.txt`: stdout of
  `listKeysCommand(ListPublicKeys | ListPubFinger | ListPrivKey, -1)` served all.b64.

## Keys, in node_data/all.b64 order

| # | name | type | comment |
|---|------|------|---------|
| 0 | rsa-2048 | ssh-rsa | `alice@example.com` |
| 1 | rsa-4096 | ssh-rsa | `legacy key with spaces` |
| 2 | ecdsa-256 | ecdsa-sha2-nistp256 | `légacy clé ✓` |
| 3 | ecdsa-384 | ecdsa-sha2-nistp384 | `work-laptop` |
| 4 | ecdsa-521 | ecdsa-sha2-nistp521 | `` |
| 5 | ed25519 | ssh-ed25519 | `ed25519 test key 2026` |
| 6 | dsa-1024 | ssh-dss | `dsa legacy key` |

## sha256

```
660924ee9e731c2f6951f9199069afc94a35ea33287cd3ef224831e2b5021c4c  blobs/dsa-1024.bin
b73a9de42e73c2f93854857fc7adaa9e74d5cf0c73b337949b4b7880c6bfb225  blobs/ecdsa-256.bin
bc78aef24243822f2dc8d1807a5f60dc14df6b8fdbee81f943ac7b219c087636  blobs/ecdsa-384.bin
253d9b7e4b12d3fcfa805022e480dacf5ac624afdc2953f1305f9104cfefe147  blobs/ecdsa-521.bin
d0e6c4234839f4cabaed5bf426e02c16e55099946f51becfe9f9a60280da3939  blobs/ed25519.bin
3a6856d67752cac1bfd29f631ce4e4a0d3be04fa32df4f87048ad0418e785d94  blobs/rsa-2048.bin
40dfce278582a87ae3c02aa54662d6a81794d572df16237eb9165c7f2abe93e6  blobs/rsa-4096.bin
549b93729b0ce7baf4234ca54a705dc9445eaab98054f6c11951b85b215a1c2f  golden/cli_list_all.json
37517e5f3dc66819f61f5a7bb8ace1921282415f10551d2defa5c3eb0985b570  golden/cli_list_empty.json
8492a862f926df72836e4faa170f4027a4fc7d590bebd490332a48cb37330aa4  golden/private_all.txt
9d71f216e28f7a81d2ec7cc25bfca3b6050c50f79e9ae6adf1a46aee017075b7  golden/public_all.txt
f88e85bbb0813f44c2fd2c85000aa8e37910b05ac6f7cee25684da91e388149b  golden/public_l_all.txt
a69409426e41ec952b941b71006ec4d937cdc0d12531b3df630f298742d5ad91  keys/dsa-1024
25a22a0ae56dc8ce86443e748e2f81c6d3e18a13f75afee197027dc1c2ae6e99  keys/ecdsa-256
83f7b577544c81dbe75cd414dd45d21df138c5a2ce74ba55053024db6b89a18d  keys/ecdsa-384
2288df02aaae8f083a28ea7a77f02d1db33305c40d4985153415465029649ac1  keys/ecdsa-521
c3e8434a857a039eed608db56090679a0471b8f768b7164e63142392a2bfd6c7  keys/ed25519
414e05f8b8c631ba2988f5fc951dad7e4fada0c820c9feae1161296bc283f1f9  keys/rsa-2048
5900d9ad20c2b0e437a1ef9904e6f83310261676c3fc5770bd87b0f1252f2308  keys/rsa-4096
2480550177d4c1ad69dceba1e53b19f8992829978d1329d811d76c70f7d69f9f  node_data/all.b64
1b0d47dd77aaff2a81afd6b5f57ea2cc844cea904e8c3c5a51d2c514fc1b2a34  node_data/dsa-1024.b64
400659e755c0c0634cc4063f989a81d622cbc5c10c3eadfcbd0392b16622471b  node_data/ecdsa-256.b64
80176284e14d9f774005f1442bb9c2108242a3f8b9cbde78960c1bb2f0bfb177  node_data/ecdsa-384.b64
6a04b46885a6f359354a4aca5cf72631aec86b9f8a25d054cfd489b02a1ded49  node_data/ecdsa-521.b64
f28a8713349c3c18975959dd56655a132d14671e8a1b2ff3d1171cfbf5495219  node_data/ed25519.b64
67b01e22302cc8f6d98a943c9a7499a77ae5d8a4bc87fb6fcc9624b7cc2ac7a2  node_data/empty.b64
b6f7aac51effccc713f3ff65e163e5f861e66f263a602dfbf7ee8b29ecab3775  node_data/rsa-2048.b64
c55216d9024d7102af7d2b1d7d07e02b44729442ac078393514a22108940ebb1  node_data/rsa-4096.b64
```
