# UNØ / DØS

**v0.9 Developer Preview · 独立監査前のレビュー募集版**

UNØ is a small language and Rust runtime for business applications. DØS is the integrated data-management layer. This repository contains the selected Rust source, synthetic examples and installer source for the initial preview. It is not the complete internal repository or its history.

## Review scope

- Local, isolated experiments using synthetic data only.
- Windows x64 Basic and Rocky Linux x64 Standard are the initial planned installer targets.
- V4 catalog, populated migration, recovery operations and untrusted extension execution are not supported preview functionality. Experimental source may be present for review.
- No production use, public-facing listeners, personal data or secrets. The local Witness is not an independent off-host guarantee.
- Independent security review is incomplete. This is not a security certification.

## Build and review

Requires a compatible Rust toolchain (internal checks used Rust 1.100.0).

```sh
cargo check --locked --manifest-path rust/un0-native-server/Cargo.toml --features preview-v09
cargo test --locked --manifest-path rust/un0-core/Cargo.toml
cargo test --locked --manifest-path rust/un0-native-server/Cargo.toml --features preview-v09
```

Use only the restricted preview feature for preview builds. Installer scripts are included for inspection, not as a ready-to-run installer bundle. Binary distribution and signature status will be announced separately.

## レビュー募集 / Review

言語仕様、入力検証、データ整合性、設計、インストール手順についてご意見を歓迎します。
- Public review discussion: https://github.com/resoarc/resoarc-site/issues/120
- Project site: https://un0.resoarc.com/
- Private security reporting: resoarc0001@gmail.com (do not include confidential information or working credentials).

Original project contributions: Apache-2.0; see LICENSE and NOTICE. Third-party components remain subject to their respective terms.
