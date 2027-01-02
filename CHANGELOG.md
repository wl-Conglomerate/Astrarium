# Changelog

## [1.1.1](https://github.com/wl-Conglomerate/Astrarium/compare/v1.1.0...v1.1.1) (2027-01-02)


### Bug Fixes

* **inventory:** use latest NullForge features for ACLs and validation ([18388fa](https://github.com/wl-Conglomerate/Astrarium/commit/18388fa36230a36e27cd88f48c8ee22d335148e0730c3b75f7cf4f4e31c2c1b1))
* **rollout:** accept sha256 commit hashes in ancestry check ([f3eabfe](https://github.com/wl-Conglomerate/Astrarium/commit/f3eabfe83d2a70913bf703583ed7ab7107d912eac80d1f23cfa36016e24074f8))

## [1.1.0](https://github.com/wl-Conglomerate/Astrarium/compare/v1.0.0...v1.1.0) (2026-12-28)


### Features

* **template:** add labels and PR labeler workflows ([fab1caa](https://github.com/wl-Conglomerate/Astrarium/commit/fab1caae5ab6e11fa079eb14cfa96b791c1834314dc2923f9c38244e52744247))


### Bug Fixes

* **check:** skip haproxy check on no-op configs ([a53e923](https://github.com/wl-Conglomerate/Astrarium/commit/a53e923290ffc36632dbbcd543118b99029b376d2f0e8203fd4c36292bdb2586))
* **template:** support optional auth for python packages ([5960005](https://github.com/wl-Conglomerate/Astrarium/commit/596000539699d71eae2f09d761d9fe91a4ff2178006a704b3f1031bd1e6ae313))

## 1.0.0 (2026-12-28)


### Features

* **check:** pre-deploy config verification with throwaway keys ([e530268](https://github.com/wl-Conglomerate/Astrarium/commit/e530268a27f01005be7d8169315c8bed6aa60d713fa4097a71b145044006be0d))
* **core:** typed errors, repo discovery, runtime dir, CLI shell and command groups ([51b91ea](https://github.com/wl-Conglomerate/Astrarium/commit/51b91eaf903df99dac21625ac95d58b20ded85adddf8ac061aac17b47fe9059e))
* **doctor:** manifest and topology consistency checks ([a613f3d](https://github.com/wl-Conglomerate/Astrarium/commit/a613f3d1ce015f6c432497324a53dc41cab719f8fee842023f832e41ea4cac85))
* **init:** arium init from bundled template ([8e2c1b3](https://github.com/wl-Conglomerate/Astrarium/commit/8e2c1b3b6f08a2d3b287ecb5fe3885dd7f0e70ea66abfc5ce6862f04218aeeb4))
* **inventory:** nullforge casts, access runes and provision command ([83018e7](https://github.com/wl-Conglomerate/Astrarium/commit/83018e7c8769890323a63b0386d4d3a9fe8fccbf6cedd12151a66b32243071cc))
* **manifest:** manifest models, layering, presets and schema generation ([d0780fe](https://github.com/wl-Conglomerate/Astrarium/commit/d0780fed9a90530b6c40d5c66797dc6fe6526c86407612a16f87a9a650bb4798))
* **notify:** discord run summaries ([2b431a4](https://github.com/wl-Conglomerate/Astrarium/commit/2b431a4fd88963e41ddb1090a6858f3144091eadff7bbac81a71872f3dbbe381))
* **payloads:** node apply payload with validation and rollback ([43ebecd](https://github.com/wl-Conglomerate/Astrarium/commit/43ebecd612715ee4e33f37afa4e6b10039042b677c6575da359487472727e465))
* **rollout:** deploy command with canary rollout and exit key rotation ([38d7bf2](https://github.com/wl-Conglomerate/Astrarium/commit/38d7bf2c5f7178aa8663727113d27f82290be06202f3a404d65058f867b3017c))
* **secrets:** sops keystore, masking, keys and recipient management ([4cb1cc8](https://github.com/wl-Conglomerate/Astrarium/commit/4cb1cc83c6a953b4ae6060459594c60dc6f6f35f1c26d2b554c7950ef842b354))
* **sshcfg:** ssh config rendering, fleet ssh and fleet pdsh ([ce25aa5](https://github.com/wl-Conglomerate/Astrarium/commit/ce25aa591f7ccf8b847307d6cb42a55595e8b10d4eeedc9f79ac441b8d5da6b0))
* **status:** node reachability and version status ([3cbd092](https://github.com/wl-Conglomerate/Astrarium/commit/3cbd0921b30bffbadaac3d401630f84ec746efebf12c6baa06615e38639a7830))
* **template:** copier template bundled in the package ([9bd6c6f](https://github.com/wl-Conglomerate/Astrarium/commit/9bd6c6fe2a7b0a26404f2f0a4aa8ff456e6594521203b0881e30aad3abf3758d))
* **topology:** hexrift bridge and shared build pipeline ([2bdd77e](https://github.com/wl-Conglomerate/Astrarium/commit/2bdd77ea5cb78df1c50a943238ff1695f21589d70fb1ce02583d68b0f3fefe51))
* **versions:** version registry, probes, bumps and pin application ([212675b](https://github.com/wl-Conglomerate/Astrarium/commit/212675be252ebfe3585b10d9fb44176fc3fdb9e3320b011a41d33cff6f3e57df))


### Documentation

* add README ([f442eaf](https://github.com/wl-Conglomerate/Astrarium/commit/f442eafe6f5a53e547c265b505629a96bc00ee69586725a845a988d2c1a6a016))


### Miscellaneous Chores

* trigger 1.0.0 release ([e16b038](https://github.com/wl-Conglomerate/Astrarium/commit/e16b0381c388f39e5f868039efa7e1cc42d961a79dbd780df716590cde88898f))
