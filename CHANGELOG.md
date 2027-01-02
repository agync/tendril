# Changelog

## [0.10.0](https://github.com/agync/tendril/compare/v0.9.0...v0.10.0) (2027-01-02)


### Features

* **cli,docs:** add repeatable --relay HA and docs ([48a9b10](https://github.com/agync/tendril/commit/48a9b10aa849b6d231bccef65f8fb69ee0ffb58f))
* **cloudflare:** add sharded Durable Object relay ([85bf27d](https://github.com/agync/tendril/commit/85bf27d51667cd24c200fc98dffb43bbccf341fb))
* **deploy,docs:** add systemd and Fly HA configs ([9ef5684](https://github.com/agync/tendril/commit/9ef5684377a7189a63e8ac6aa66bb63e2105a5a5))
* **relay:** add mTLS HA mesh and sharded engine ([03e5ea9](https://github.com/agync/tendril/commit/03e5ea9540505080e6238b87082498fc888367fb))
* **site:** add dedicated /relay deployment page ([96cd768](https://github.com/agync/tendril/commit/96cd7682c73f0093dc5450954f0c302823938315))


### Bug Fixes

* **relay:** sync conn index and test convergence ([e309d33](https://github.com/agync/tendril/commit/e309d33566402e73bbbbc817e800b5f5d7b49231))

## [0.9.0](https://github.com/agync/tendril/compare/v0.8.0...v0.9.0) (2027-01-01)


### Features

* **bindings:** add share links across SDKs ([d14ff23](https://github.com/agync/tendril/commit/d14ff239503d9b0b8b49b76db6b8280a4ffc367b))
* **bindings:** expose await_host_confirmation ([fc4b01c](https://github.com/agync/tendril/commit/fc4b01ce4cef06d34dbf411aca3e621caf9cbaf1))
* **bindings:** expose forget_host across SDKs ([3db0535](https://github.com/agync/tendril/commit/3db05358f46f8a8f3e89a8fcf9aa0716a851ad17))
* **bindings:** expose pairing URI exp across SDKs ([59ded7b](https://github.com/agync/tendril/commit/59ded7b942893fec65e9905a685c7bc08abd2716))
* **bindings:** expose session route across SDKs ([50215fd](https://github.com/agync/tendril/commit/50215fd97409e608504d364dc9796a6f7e117fa8))
* **cli,ffi,wasm:** expose forget_host ([d61c58c](https://github.com/agync/tendril/commit/d61c58c30b3a3c7ad9118f457b524a9867ee9558))
* **cli,ffi,wasm:** expose pairing URI exp opt-in ([39e2fe7](https://github.com/agync/tendril/commit/39e2fe7594e4422ef32893d2be5ea4aa7f5fd2d3))
* **cli,ffi,wasm:** expose pending relay and await ([202d370](https://github.com/agync/tendril/commit/202d3702351d0f76d24949bceea266d4f9c58907))
* **cli,ffi,wasm:** expose share link APIs ([66d41cd](https://github.com/agync/tendril/commit/66d41cd82673a4770c095f20e72232e9efff3304))
* **core,runtime:** add initiator-side forget_host ([ebfff60](https://github.com/agync/tendril/commit/ebfff60ed576fdf08c37b78ee23c712721bfc72a))
* **core,runtime:** add optional pairing URI exp ([08a1683](https://github.com/agync/tendril/commit/08a1683b3690cb3fb1da25ad80546b0247482127))
* **core,runtime:** add pending relay and await ([cca1e78](https://github.com/agync/tendril/commit/cca1e78c3ea8dc0d7c6011df144c5acbe4e14b5a))
* **core,runtime:** add revocable share links ([97572b5](https://github.com/agync/tendril/commit/97572b52cc4e855cc61a4ee4bc03b691da822c7d))
* **core,runtime:** add SessionRoute and event ([48c12aa](https://github.com/agync/tendril/commit/48c12aac74f56480dbc362d86510d1b3f310d7a5))
* **examples:** add crdt expiring-grant starter ([91bc34e](https://github.com/agync/tendril/commit/91bc34ec166dad8ac81b31374404c936a42b8cb9))
* **examples:** add mcp phone approval starter ([0e5c1e3](https://github.com/agync/tendril/commit/0e5c1e39b778b3e5829d0686457d05a59ded03c4))
* **ffi,wasm:** expose session route json ([7e3237a](https://github.com/agync/tendril/commit/7e3237aad47d26e7e34940c24e3bcbd4f641ad60))


### Bug Fixes

* **cli:** re-check v2 CRL nonces in print guard ([66a7bfd](https://github.com/agync/tendril/commit/66a7bfdecbc29bab94d785851a4bc3c94f773e2a))
* **runtime:** check CRL on explicit relay drop ([90d3496](https://github.com/agync/tendril/commit/90d34969011c5525c9e6c41fed91033527085c1b))
* **runtime:** release pairing lock during v2 msg3 ([3cdb724](https://github.com/agync/tendril/commit/3cdb724b097382c20dc270ce315baf82ec50da36))
* **webtransport:** stop unknown uni with 0x0103 ([77112f4](https://github.com/agync/tendril/commit/77112f47bcf80c5343bf36356c24d5d3c1faee4c))

## [0.8.0](https://github.com/agync/tendril/compare/v0.7.1...v0.8.0) (2026-12-31)


### ⚠ BREAKING CHANGES

* **core:** HostHello now requires key_proof; Wire v2 msg2 minimum envelope length rises from 4096 to 8192 bytes (buckets 4096, 8192, 16384, 32768, 63488). Single-frame rotation chains cap at 3 links on both Wire v1 and Wire v2.
* **core:** RotationRecord JSON now requires new_sig; sign_rotation and sign_rotation_deterministic take &SigningKeypair for new_signing.

### Features

* **bindings:** expose group v2 member removal ([5dea671](https://github.com/agync/tendril/commit/5dea67133462b7c8465513c1531a4b65787dd0b0))
* **bindings:** flag entries that look alike ([f7c43cf](https://github.com/agync/tendril/commit/f7c43cf33770adf943c85ca5fc1ceeab6dade9bc))
* **cli:** add group v2 revoke-grant command ([53677cc](https://github.com/agync/tendril/commit/53677cc620d291281982d8be1be9edab032924f0))
* **cli:** list peers and their entries ([5c10096](https://github.com/agync/tendril/commit/5c100962a2e586ad96309c3ecc10352e91debd22))
* **core:** require HostHello.key_proof ([2564cfa](https://github.com/agync/tendril/commit/2564cfaa86070bcb8086e9e03a8e417f7de6e0fb))
* **core:** require RotationRecord.new_sig ([80c2ffb](https://github.com/agync/tendril/commit/80c2ffb5cb26bb0ac473fdd60b00810871887272))
* **groups:** add v2 member removal command ([63729a0](https://github.com/agync/tendril/commit/63729a094d9eae35a326c43c51ab78656f6bade1))
* **p2p:** make DNS fallback configurable ([5c99fdf](https://github.com/agync/tendril/commit/5c99fdfc342b7fb0a43f8473e85a2e91b526f257))
* **runtime:** replace wtransport with quinn shim ([f1bf3fa](https://github.com/agync/tendril/commit/f1bf3fae27d7bb1e8b07b29773a8f537f134f432))


### Bug Fixes

* **cli:** catch post-shutdown reset in pipe ([bc57a34](https://github.com/agync/tendril/commit/bc57a348302bf5cedbe46012f3e3c0fa174f54b6))
* **groups:** block signing locally revoked peers ([6fa5182](https://github.com/agync/tendril/commit/6fa518290c3fa4b278ac0870aa70764c1c87f03b))
* **groups:** check signing_pub_hash on revocation ([a0ddd2c](https://github.com/agync/tendril/commit/a0ddd2cfde62ad8c678f3f792ae290fbd9cf4a58))
* **groups:** confirm one-shot broadcasts arrived ([432baaf](https://github.com/agync/tendril/commit/432baafc2c0f328c357cb54473fb558d1b036815))
* **groups:** reject mismatched v2 proposal keys ([63b9350](https://github.com/agync/tendril/commit/63b935044349a2e11f7925d3edf0b45f8aec6d62))
* **groups:** warn when v1 root trails stored seq ([1ac5dda](https://github.com/agync/tendril/commit/1ac5dda6046ac91b5f755e365411fca7cd832b29))
* **roster:** refuse foreign CRL slot takeover ([793582d](https://github.com/agync/tendril/commit/793582d73262f0654ee0cf020226f500ca821170))
* **runtime:** defer wire v1 pongs until admitted ([5dc03cd](https://github.com/agync/tendril/commit/5dc03cd9ba8e1f79031f4ca61389f5fbfbd7f7e2))
* **runtime:** keep messages read with close ([a3f2f35](https://github.com/agync/tendril/commit/a3f2f35f2733fa23fc91af2606e4d179a65bb7c7))
* **runtime:** keep offers and errors on drop ([e6461f1](https://github.com/agync/tendril/commit/e6461f154de6056bad9be4dcba412083b16a46c9))


### Performance Improvements

* **core:** isolate ML-DSA-65 stack frames ([c3de105](https://github.com/agync/tendril/commit/c3de10578fbf2a198e60419f5377d625c0d9b397))

## [0.7.1](https://github.com/agync/tendril/compare/v0.7.0...v0.7.1) (2026-12-29)


### Bug Fixes

* **ci:** extract maturin zip with python on windows ([cd212b6](https://github.com/agync/tendril/commit/cd212b6cb20237547667c25b7864cd9abba7f78b))

## [0.7.0](https://github.com/agync/tendril/compare/v0.6.3...v0.7.0) (2026-12-29)


### Features

* **bindings:** return what a revoke reached ([1dd6cc1](https://github.com/agync/tendril/commit/1dd6cc115ce68072e27c671247c3490e28a39471))
* **cli:** name what else a revoke revoked ([19ce576](https://github.com/agync/tendril/commit/19ce576a5cd7cdcf9d159fddb6a2d9dd460b571f))
* **cli:** say how many removals a group has left ([54520ce](https://github.com/agync/tendril/commit/54520ce481982f546096f3f450e82d5eab25c9d4))
* **core:** tell what else a revoke reached ([0c96a96](https://github.com/agync/tendril/commit/0c96a96e58444bfb8c404e75ea67cfa7a3faf79a))


### Bug Fixes

* **cli:** check again before sending a group key ([d9bff05](https://github.com/agync/tendril/commit/d9bff05a7929373cf3b9854c74b591a0a9ade8b6))
* **cli:** keep revoke-token off group grants ([5e2a0bf](https://github.com/agync/tendril/commit/5e2a0bf822eb5c1e9937ba1ee991af3a53a538b0))
* **cli:** say push-admin sent, not accepted ([35460d2](https://github.com/agync/tendril/commit/35460d2042ac3bdcaa6c01bd9e58fabbacb73138))
* **core:** count every list the group root signed ([0a33469](https://github.com/agync/tendril/commit/0a334694d7c7be86fa226032326e9f36a3288fa5))
* **groups:** check group data at the hand-out ([bfac07f](https://github.com/agync/tendril/commit/bfac07f32569a4a23456793d6220efbb0d145a03))
* **groups:** close a pool without a runtime ([b3046c4](https://github.com/agync/tendril/commit/b3046c4d42ed581a03eca31fcd82424f2800fb5b))
* **groups:** keep a newer grant over a pushed one ([542901d](https://github.com/agync/tendril/commit/542901d070188340e4ec09503f449bbdf5608bac))
* **groups:** keep messages when their link ends ([312faeb](https://github.com/agync/tendril/commit/312faeba33e3c5bd749cb77298054431f600d29c))
* **groups:** keep the rest of a read of a link ([9ba8cf3](https://github.com/agync/tendril/commit/9ba8cf39951ac2d65e075fcdd8639bba81f65e50))
* **groups:** watch the store on a later runtime ([95a3a0a](https://github.com/agync/tendril/commit/95a3a0a61d5cb0accfd83b3235d938d9c7b686ad))
* **runtime:** box session drivers in group enums ([949a061](https://github.com/agync/tendril/commit/949a061c78d1d8c733866b96bdabad2a82cd17b0))
* **runtime:** check session data at the hand-out ([240cd0b](https://github.com/agync/tendril/commit/240cd0b2d5e23e542cee75e555eeae69b4efa44c))
* **runtime:** let a root sign without the key ([38088d3](https://github.com/agync/tendril/commit/38088d3b0bc68079c1b53ac4e4d0544b2cbaae15))
* **sessions:** recheck a stream on a new grant ([33e580e](https://github.com/agync/tendril/commit/33e580e0f61c3df3a815ec9ed9a9ec6e8d449424))
* **store:** count a write once it is visible ([a230a20](https://github.com/agync/tendril/commit/a230a203e1288a408640ed953f34a8a8ccf8cd49))
* **webtransport:** dial again after a stream close ([f59597d](https://github.com/agync/tendril/commit/f59597d7a5a5cbe4a10cc233a6c9de54b6a777ba))
* **webtransport:** prove addresses when half full ([3260679](https://github.com/agync/tendril/commit/32606792d9f614eadfa7f9dba06dd799e340d011))

## [0.6.3](https://github.com/agync/tendril/compare/v0.6.2...v0.6.3) (2026-12-29)


### Bug Fixes

* **web:** end open sessions on a revoke ([423c996](https://github.com/agync/tendril/commit/423c9960fdd18ba113f9862399679a811ec75dc8))
* **web:** refuse members this browser revoked ([5e89a92](https://github.com/agync/tendril/commit/5e89a92fa60a822f442ede0c254a511c8dcd18f9))

## [0.6.2](https://github.com/agync/tendril/compare/v0.6.1...v0.6.2) (2026-12-29)


### Bug Fixes

* **groups:** end a stream at the first lost chunk ([50e664b](https://github.com/agync/tendril/commit/50e664b070dac62601451af356981ecc37697621))
* **pairing:** hash a claim outside the locks ([69840be](https://github.com/agync/tendril/commit/69840bebc1633d15599a99e274712e5f6ab78c4b))
* **pairing:** hash a client claim off the workers ([6c68abf](https://github.com/agync/tendril/commit/6c68abf7427c6ba61eaca14224717c23338284c3))

## [0.6.1](https://github.com/agync/tendril/compare/v0.6.0...v0.6.1) (2026-12-29)


### Miscellaneous Chores

* release 0.6.1 ([bba4975](https://github.com/agync/tendril/commit/bba4975ba095f1e0df58d86b31d33369b9363a86))

## [0.6.0](https://github.com/agync/tendril/compare/v0.5.0...v0.6.0) (2026-12-28)


### ⚠ BREAKING CHANGES

* **webtransport:** limit unauthenticated peers
* **ffi:** answer waiting peers side by side
* **runtime:** end the session of a revoked peer
* **p2p:** take 64 KiB until a peer is accepted
* **cli:** keep serving while a relay is away
* **relay:** reconnect a lost relay listener
* **groups:** open an expired group to renew it
* **groups:** keep an unfinished root change
* **groups:** block devices this host revoked
* **core:** stop peer lists revoking others
* **relay:** limit per client behind platforms
* **cloudflare:** refuse blank admission values
* **web:** check pinnedHost against the URI
* **swift:** add byte streams
* **kotlin:** add byte streams
* **runtime:** `ConnectOpts` has a new public field, `stream`. Code that writes out every field must set it.
* **runtime:** `RuntimeError` has a new variant, `Stream`. A `match` without a wildcard arm needs one more.
* **swift:** TendrilError gains grant(code:message:), which an exhaustive switch must handle.
* **kotlin:** connectWithOptions takes a new parameter, skipHeldGrant, so code compiled against the old AAR must be rebuilt.
* **runtime:** keep and present delivered grants
* **core:** resolve a two-way peer by device id
* **node:** expose peers, paths, pairing codes
* **python:** expose peers, paths, pairing codes
* **node:** make session authorize synchronous
* **bindings:** expose the session write limit
* **swift:** add peers, paths and pairing errors
* **core:** refuse paths an app may misread
* **runtime:** lengthen and guard session writes
* **relay:** give bridge writes a 30 s limit
* **ffi:** expose peers, paths and pairing codes
* **core:** refuse ambiguous path escapes
* **core:** CoreError gains PairingSasMismatch and PairingSasRequired in place of ProtocolViolation.
* **android:** the app now owns its backup policy and declares TendrilForegroundService if it uses it. The backup rule resources exclude filesDir/tendril only. See upgrading to 0.6.

### Features

* **android:** add an x86_64 slice to the AAR ([dfbc195](https://github.com/agync/tendril/commit/dfbc19552e4be17500d142b0df26294905cf6db4))
* **bindings:** add a session write limit ([e0a49d3](https://github.com/agync/tendril/commit/e0a49d3ec5b37383b13f38c37f43a20b028a366a))
* **bindings:** expose the session write limit ([d3e3b9f](https://github.com/agync/tendril/commit/d3e3b9fa65e6cc1e97784239c678220d9557f3dd))
* **bindings:** let the helper skip a held grant ([2de2820](https://github.com/agync/tendril/commit/2de2820fb85b992b289c509701762fe9084533f3))
* **bindings:** report a rejected grant ([f1f4702](https://github.com/agync/tendril/commit/f1f4702ec0ec13d9b89533f1f3242665ac507393))
* **cli:** add --write-timeout-ms ([9e197b7](https://github.com/agync/tendril/commit/9e197b7db53b38e7a2be9cf668fc4d529ce9a2fd))
* **cli:** add pipe and serve --expose ([f0a2fc2](https://github.com/agync/tendril/commit/f0a2fc2c886ac7c4f0a56d2562fa628938d8f2aa))
* **cli:** list groups that hold a revoked device ([74e16ba](https://github.com/agync/tendril/commit/74e16bab963d920fa13e4034f6e432a3a5cb4a98))
* **core:** add peers list and SAS error codes ([f433ee8](https://github.com/agync/tendril/commit/f433ee8e90e1a0d4d843dc47940d653f3d3d0e29))
* **core:** add sans-I/O byte stream ([c66d20e](https://github.com/agync/tendril/commit/c66d20e6bcb37b0d5a035311e1d15718617c8852))
* **core:** count changes of who a roster admits ([2c7250b](https://github.com/agync/tendril/commit/2c7250b7b9bbd5da3de4efb69a9106e75447192d))
* **core:** deliver grants and keep held ones ([c03073d](https://github.com/agync/tendril/commit/c03073d87be9b778ceb0564d0950dd77ecde262c))
* **core:** expose the grant time parser ([a039603](https://github.com/agync/tendril/commit/a0396033afa8921ce1f2a7e9842297b961cf835a))
* **core:** negotiate stream/v1 on sessions ([59dfb85](https://github.com/agync/tendril/commit/59dfb85e3b9ebec3dd6c48638150d7cf01379d68))
* **examples:** add runnable quick starts ([ec6307c](https://github.com/agync/tendril/commit/ec6307c4d993fa622235aa74b90935285cedcc03))
* **examples:** serve an HTTP app over a session ([e8b6a90](https://github.com/agync/tendril/commit/e8b6a90637db43f88bcffa74bb096c8643ec5278))
* **ffi:** add a session write limit key ([3892058](https://github.com/agync/tendril/commit/38920586bf7cfa38ec5cc9e3353c481d24ac9c2c))
* **ffi:** add byte streams to the C ABI ([46c7850](https://github.com/agync/tendril/commit/46c7850f9807219701369f71d34ed292904c5b42))
* **ffi:** add tendril_session_grant ([ddd53f3](https://github.com/agync/tendril/commit/ddd53f35bca8f18ff45fd914b099b6134d17aeb1))
* **ffi:** expose peers, paths and pairing codes ([8d18dfc](https://github.com/agync/tendril/commit/8d18dfc3e76f18ceaf7117de67569ec50415aeb6))
* **go:** add byte streams ([e45f7ac](https://github.com/agync/tendril/commit/e45f7ac1607e5efbd064db3fef19c35fe3f683aa))
* **go:** add peers, paths and pairing errors ([c17dbed](https://github.com/agync/tendril/commit/c17dbedb8ebc1c35f3b3ac1247c0c55695900fb9))
* **go:** grant on an open session ([417639c](https://github.com/agync/tendril/commit/417639cd3cc5c3ded9f18460402108375077e5e4))
* **groups:** add group renew commands ([330431b](https://github.com/agync/tendril/commit/330431b9c126397fa938120a1349d004bf1937ab))
* **groups:** keep an unfinished root change ([c22cb3f](https://github.com/agync/tendril/commit/c22cb3fe3e4981dacca395af43d45e5bc38c808b))
* **groups:** open an expired group to renew it ([84645a6](https://github.com/agync/tendril/commit/84645a69ecaf932528ed785821cc78a23a24ea99))
* **kotlin:** add byte streams ([b5bf9c6](https://github.com/agync/tendril/commit/b5bf9c63575e48e51b01ff5e24591e49a0c22a68))
* **kotlin:** add peers, paths and pairing errors ([b07b800](https://github.com/agync/tendril/commit/b07b800a22095a3b5bd61fef4f381b10a3274c54))
* **kotlin:** add TendrilConnection helper ([3d51ab2](https://github.com/agync/tendril/commit/3d51ab2bdace3aefa91802c10acd927aa1c31ba8))
* **kotlin:** grant on an open session ([b45e264](https://github.com/agync/tendril/commit/b45e264ffb330d8fad91b2e106389c1f1778ad49))
* **node:** add byte streams on sessions ([c872980](https://github.com/agync/tendril/commit/c872980d1e5cc7d823926f8f1a682380e7fa3816))
* **node:** expose peers, paths, pairing codes ([b051db1](https://github.com/agync/tendril/commit/b051db13140864c7243de8941b605d7bb1b32c11))
* **node:** grant on an open session ([285b603](https://github.com/agync/tendril/commit/285b6030952b9b0f1593cd0e6948386a591f2922))
* **node:** make session authorize synchronous ([653dbe6](https://github.com/agync/tendril/commit/653dbe6dd2e9efe3d030da59cdd7a3b065c12154))
* **node:** package the addon for npm ([608fc50](https://github.com/agync/tendril/commit/608fc5014d3ed66cee631497c349700ac09a66db))
* **python:** add byte streams on sessions ([76fc107](https://github.com/agync/tendril/commit/76fc1070d6ee6ce0c508b55731f32236ff657ed1))
* **python:** expose peers, paths, pairing codes ([970bd4d](https://github.com/agync/tendril/commit/970bd4d87da86a3ef7471f0a465f91b2ee164479))
* **python:** grant on an open session ([72542d8](https://github.com/agync/tendril/commit/72542d802f82d916deddb1d8ad6ae875a24bd5ec))
* **runtime:** accept and check stream sessions ([8266eb6](https://github.com/agync/tendril/commit/8266eb6f1d517a9b5a0d79d05226db21943aa91f))
* **runtime:** add a pump for accept calls ([1f60fc6](https://github.com/agync/tendril/commit/1f60fc6d2c1d3b1b677acdab3a2a263735d809aa))
* **runtime:** add a stream error variant ([b8629ac](https://github.com/agync/tendril/commit/b8629acec8fc31a81a847768a32909f09f3d7d7d))
* **runtime:** ask for a stream on reconnect ([a013340](https://github.com/agync/tendril/commit/a01334005a4867f81059c08b88b326ac6ed30a5b))
* **runtime:** end idle streams on a revoke ([00f053d](https://github.com/agync/tendril/commit/00f053d4d2a3ed3a410a484220e55839d53bcfe2))
* **runtime:** grant on an open session ([1d69131](https://github.com/agync/tendril/commit/1d691316761b2bb4674337e1f7c6c87a6e7a2df5))
* **runtime:** keep accepting after bad attempts ([9dcd819](https://github.com/agync/tendril/commit/9dcd8194d8f3e319ba7e02a3296d9d7f172d678a))
* **runtime:** keep and present delivered grants ([855482f](https://github.com/agync/tendril/commit/855482f5c43171a68c49cfb080eba895a8d78dde))
* **runtime:** open the byte stream of a session ([294a30a](https://github.com/agync/tendril/commit/294a30a83e22aeabc4929bbe7a8f44553341b526))
* **site:** refresh for 0.5 and groups v2 ([#144](https://github.com/agync/tendril/issues/144)) ([1e00fd7](https://github.com/agync/tendril/commit/1e00fd7729497b5711877edd453e86f94cc13d74))
* **swift:** add byte streams ([4e6f740](https://github.com/agync/tendril/commit/4e6f7404622393305bb67339d0fa31e2ba609ab9))
* **swift:** add peers, paths and pairing errors ([f2f3b5b](https://github.com/agync/tendril/commit/f2f3b5b91945feee14b0ae73921cb396069114b5))
* **swift:** add TendrilConnection helper ([b7de324](https://github.com/agync/tendril/commit/b7de324a2029ab2e5304f493f34a0aab711f6651))
* **swift:** grant on an open session ([49879ca](https://github.com/agync/tendril/commit/49879cab7e8708c0a9a119b909c9f07730bc4d98))
* **web:** expose peers, paths and pairing codes ([ab5e316](https://github.com/agync/tendril/commit/ab5e3165efcca5d222137cda513f3449625dd2bb))
* **web:** keep and present delivered grants ([761d844](https://github.com/agync/tendril/commit/761d844829bde4332de39bc4b20e0e172fefa563))


### Bug Fixes

* **android:** stop overriding app manifests ([a67dd15](https://github.com/agync/tendril/commit/a67dd1539dae414d50d8bc915ac676154a5b797d))
* **android:** stop the service on FGS timeout ([2529442](https://github.com/agync/tendril/commit/2529442a24bacd3f84961017585519e6a97cb5e8))
* **apple:** build for macOS 13 and iOS 16 ([110cb8c](https://github.com/agync/tendril/commit/110cb8ce8deef77d43ffc61b6919101230a9cbd1))
* **bindings:** check a pin before the code ([0a8a0f3](https://github.com/agync/tendril/commit/0a8a0f3c7bd37f971a0e7042e14da6c7d3f5d042))
* **bindings:** enter runtime in v2 sync calls ([ebc6bc6](https://github.com/agync/tendril/commit/ebc6bc63f00c36a622eeea4baa22197fddbd476a))
* **bindings:** name one path encoder ([d9eb8da](https://github.com/agync/tendril/commit/d9eb8da133d20fef002e0352535b4977854016a1))
* **bindings:** never parse a checked path as URL ([f86207b](https://github.com/agync/tendril/commit/f86207bbc2c7f4f2c252046c78914d697c17874c))
* **bindings:** report a failed accept commit ([e30575d](https://github.com/agync/tendril/commit/e30575dd5d53eae2cf87249aaa8ed55e980b333f))
* **bindings:** stop dialed sends after a revoke ([e12933d](https://github.com/agync/tendril/commit/e12933d32e637e9e06e432e14add119d0624dfbf))
* **bindings:** stop sends to a revoked peer ([32854e8](https://github.com/agync/tendril/commit/32854e8d86b632d24070619607150fbcdbf92a53))
* **bindings:** sync after any returned pairing ([68d7cdc](https://github.com/agync/tendril/commit/68d7cdc8d227e385d966a1775b84973a05c9a6f8))
* **build:** fail bindings/jni when javac fails ([483f282](https://github.com/agync/tendril/commit/483f282f815ee6298a9d23cbce930c61fc2db1ad))
* **ci:** fail gate closed on abandoned jobs ([4cbe103](https://github.com/agync/tendril/commit/4cbe103c3967942390d9f78463fcba3595bcac24))
* **cli:** close a revoked peer with its code ([9b1f2a6](https://github.com/agync/tendril/commit/9b1f2a66ba851a95e757167c3bec537b5cc30caa))
* **cli:** do not report a cut pipe as done ([5292798](https://github.com/agync/tendril/commit/5292798d40f93a864c7a2444200ae4737d8995bb))
* **cli:** keep serving while a relay is away ([69ac8bb](https://github.com/agync/tendril/commit/69ac8bb59e0ec1ddebe257a139b65f4b1d679a83))
* **cli:** reset a service that got a cut upload ([08b3575](https://github.com/agync/tendril/commit/08b357525db78cd6b8ca96c560bbab409c7f6791))
* **cli:** write the meeting code to pairing-out ([ac2bd46](https://github.com/agync/tendril/commit/ac2bd4691bbc16b7631bce0ed3284cb5b5375b40))
* **cloudflare:** close slow reader streams ([8d4567a](https://github.com/agync/tendril/commit/8d4567a7f06cce4bc7874cee0b50ecc1aeabddf6))
* **cloudflare:** refuse blank admission values ([8d9ff58](https://github.com/agync/tendril/commit/8d9ff58f0f98fde9012bb94f68831ecc9e8af26e))
* **core:** end sessions with a revoked host key ([3ff9afd](https://github.com/agync/tendril/commit/3ff9afdb36aca7a89aea22ab87a13cedb627bd11))
* **core:** ignore peers named like the local root ([dc4a796](https://github.com/agync/tendril/commit/dc4a79696259a15b2299a87e35017b4d8418c0ec))
* **core:** join only entries the chain proves ([de9fa40](https://github.com/agync/tendril/commit/de9fa403b9c75ad0e35c180562dcbd577d3b7a58))
* **core:** keep a session whose grant fails ([802300d](https://github.com/agync/tendril/commit/802300d957e75fa8d89855e47a0ae658bfee6c40))
* **core:** keep revoked static keys in every merge ([1fcc6e5](https://github.com/agync/tendril/commit/1fcc6e51b84584d906a2c85c0b2f04694f27020a))
* **core:** limit a received list to its sender ([f45f7ee](https://github.com/agync/tendril/commit/f45f7ee629cb06bde5f6dc3c311a2ca001cef92f))
* **core:** match both keys of a rotated entry ([0dd8e9f](https://github.com/agync/tendril/commit/0dd8e9f476cdab1b4bf990b3bd6b322205ec0dad))
* **core:** move every entry of a rotated peer ([3055f24](https://github.com/agync/tendril/commit/3055f24e4d7ef5747a6e6ac5ade6d396f81b617c))
* **core:** name the clock when a host is unproven ([874c481](https://github.com/agync/tendril/commit/874c4817612a3cf3610e7611590092d381e5c5f2))
* **core:** never report this device as revoked ([0536bfa](https://github.com/agync/tendril/commit/0536bfa94ded8d8ada93ed3826694fc0eb07a522))
* **core:** refuse a revoked host at connect ([f0a1a36](https://github.com/agync/tendril/commit/f0a1a366bfc1cf546e684afa77ac0498f49de14d))
* **core:** refuse ambiguous path escapes ([a95e7f9](https://github.com/agync/tendril/commit/a95e7f985dd4d1bd81e5f63e6990873af1dd9a3b))
* **core:** refuse paths an app may misread ([84b09bb](https://github.com/agync/tendril/commit/84b09bbd3abb0a757ce5f4d04e157d5f5daffd13))
* **core:** resolve a two-way peer by device id ([c8b4b58](https://github.com/agync/tendril/commit/c8b4b580b449d7fe6c445d1907724b8f76a7be4e))
* **core:** stop peer lists revoking others ([9687b8c](https://github.com/agync/tendril/commit/9687b8c57bbc180fe26fa22feb9159a6d53477f4))
* **examples:** build the Swift quick start ([b02bf49](https://github.com/agync/tendril/commit/b02bf49ba3979ebb1c58e9eff7f7f1018ecd1a02))
* **examples:** update the Android quick start ([657e168](https://github.com/agync/tendril/commit/657e16875c144e83b254ac0612d01afe00408e78))
* **ffi:** answer waiting peers side by side ([d89beb1](https://github.com/agync/tendril/commit/d89beb1d3723f520f758cec305e4cab6a2f00abf))
* **go:** close the session with its stream ([684f3a1](https://github.com/agync/tendril/commit/684f3a1e62f32377a76004f3b71129b9e890f86c))
* **groups:** block devices this host revoked ([67921c8](https://github.com/agync/tendril/commit/67921c83c65e9ae38bb8faa858a16e6d0c084e6c))
* **groups:** keep dialed links up over a rekey ([f085045](https://github.com/agync/tendril/commit/f085045d3d039f8d3e14b20f9882b070e3cba379))
* **groups:** keep dialed v1 links up over a rekey ([7a7e47e](https://github.com/agync/tendril/commit/7a7e47e12477b023f50f57b7c0bcc70112432ea1))
* **groups:** refuse to sign huge counter jumps ([9da1777](https://github.com/agync/tendril/commit/9da17774a82b0a030a3e6c7e890e80f9c29145db))
* **groups:** report a cut-off stream as an error ([89bc8ac](https://github.com/agync/tendril/commit/89bc8acde647d6793dd8be04dcf82e096f7eb79d))
* **group:** use link runtime in v2 close_transport ([ac889f2](https://github.com/agync/tendril/commit/ac889f2f9ae4a20ae77ad9b715fdf6876825b96f))
* keep error texts whole after redaction ([e0052af](https://github.com/agync/tendril/commit/e0052afc8684bb26397f800df0f7c290f4d88226))
* **limits:** separate half-open slots by path ([ce031e4](https://github.com/agync/tendril/commit/ce031e4f1ba3b84a3e75db3cee54479a723e05cb))
* **make:** run the Go vector checks uncached ([000fa17](https://github.com/agync/tendril/commit/000fa173251a99541da5d1b67151e4b062837f4d))
* **net:** drop blocked addresses, keep the rest ([a3d518b](https://github.com/agync/tendril/commit/a3d518b0d77ee8cb2e37ed6674c0c87cd8b3638a))
* **node:** answer waiting peers side by side ([016f893](https://github.com/agync/tendril/commit/016f893bc2d9b7103ce65f7e76e6e61fab97acf7))
* **p2p:** drop connection attempts nobody takes ([9652853](https://github.com/agync/tendril/commit/96528532912d4ef9d37ca33cce5baaa0e5176fd8))
* **p2p:** take 64 KiB until a peer is accepted ([2f86134](https://github.com/agync/tendril/commit/2f861349147eb4c59d7d15000bd1c4e1ac5b57aa))
* **python:** answer waiting peers side by side ([cfc3ed9](https://github.com/agync/tendril/commit/cfc3ed9784484da4fdd05803b846389b2069a729))
* **python:** type every export of the module ([6af2da5](https://github.com/agync/tendril/commit/6af2da50204ca8e74d6ab0cefe67324133fd5bd5))
* **relay:** give bridge writes a 30 s limit ([1fbdccb](https://github.com/agync/tendril/commit/1fbdccb563348740f47a394a0ce5a3f65438818e))
* **relay:** keep tickets with their relay ([59c16ac](https://github.com/agync/tendril/commit/59c16ac1ec0dd993e292c4ad4e1c32ded8f2e627))
* **relay:** limit per client behind platforms ([cdb36d3](https://github.com/agync/tendril/commit/cdb36d3077cafb2fdd82776b49db27b9c34d6d46))
* **relay:** reconnect a lost relay listener ([ca689e2](https://github.com/agync/tendril/commit/ca689e28a19fe3ba10d37fe1baa70fc667a6304e))
* **relay:** refresh v2 epochs after a sleep ([01ac58e](https://github.com/agync/tendril/commit/01ac58e0f83a24d7d93f131fb731342274c4a820))
* **relay:** retry a v2 epoch refused at bind ([bdf4c25](https://github.com/agync/tendril/commit/bdf4c252187ce6126a8aa8bb25dc71690412ab5c))
* **relay:** stop capping admitted listeners ([cebeede](https://github.com/agync/tendril/commit/cebeede95836b4732b7ea02742ab848f8fac1689))
* **runtime:** always finish a started close ([d33d15c](https://github.com/agync/tendril/commit/d33d15ce9f7c1563c8e9752aa6c9112061b4965a))
* **runtime:** answer clients during a claim check ([1e6f9ee](https://github.com/agync/tendril/commit/1e6f9eef1961f0a7f69097ed2a128e1423f4b89f))
* **runtime:** check host signing key on v2 ([350857a](https://github.com/agync/tendril/commit/350857afca27f415441b675b6806a1cfde11235a))
* **runtime:** check one v1 claim at a time ([f522d64](https://github.com/agync/tendril/commit/f522d6408a49d676af33dafb3e4e08f57388635c))
* **runtime:** end the session of a revoked peer ([bb5671a](https://github.com/agync/tendril/commit/bb5671a1542a69c255258e0ecda178e32f3a640a))
* **runtime:** give no event after a stream shutdown ([5e2e7f2](https://github.com/agync/tendril/commit/5e2e7f2aaf05b2cbc9287890ca046152abadf0be))
* **runtime:** keep a session whose grant fails ([8a5daba](https://github.com/agync/tendril/commit/8a5daba660fc22723a98145f641a98f61aebf79b))
* **runtime:** keep events when a poll is dropped ([cd4f31a](https://github.com/agync/tendril/commit/cd4f31abb55407259cae4ef98e8d3b8fec1a354a))
* **runtime:** keep failures between two waits ([71cb210](https://github.com/agync/tendril/commit/71cb210ecdc34e9bb1d3a626eae4f73742f43456))
* **runtime:** keep tasks going during a check ([9c9eb68](https://github.com/agync/tendril/commit/9c9eb682e52f7b2ca717714c0b22ec11b4150e07))
* **runtime:** lengthen and guard session writes ([3f2dc85](https://github.com/agync/tendril/commit/3f2dc8598d8162fa74732461ac1ca73c6543b959))
* **runtime:** name both entries in the warning ([3e5f7c1](https://github.com/agync/tendril/commit/3e5f7c10978b40eee694515fbe57dc2ee61c07ca))
* **runtime:** order pongs and never block reads ([9d26dec](https://github.com/agync/tendril/commit/9d26dec9eceb0317d09a2b3dc35605b698ae6005))
* **runtime:** reconnect by a sibling entry's secret ([3150747](https://github.com/agync/tendril/commit/3150747ef908a4867e45f6504ad52af8233a1917))
* **runtime:** refuse a v1 dial to a revoked key ([0a27246](https://github.com/agync/tendril/commit/0a2724653ef7547d3d06c66cdf93dc3ee669b06b))
* **runtime:** release a dropped session's link ([64d6401](https://github.com/agync/tendril/commit/64d64017c3456144959e270e5f3a0e6c710ea16d))
* **runtime:** report a grant a stream check drops ([f180184](https://github.com/agync/tendril/commit/f1801848d2512fbee209edcaa8c09caa0d73c54d))
* **runtime:** report a stored list before the close ([d5e519e](https://github.com/agync/tendril/commit/d5e519ee26b8c19fd74b24ebec4fd591fbcb8a6b))
* **runtime:** report a stream closed by its link ([5f4ca29](https://github.com/agync/tendril/commit/5f4ca299feae915413cf8872fac3bafc256ec3ea))
* **runtime:** report codes burned between calls ([222e865](https://github.com/agync/tendril/commit/222e8658f6ea0cf3f06b5eb28d24f6c0970ac7fd))
* **runtime:** seal only the end after shutdown ([a6bb27b](https://github.com/agync/tendril/commit/a6bb27bae75f2c35b39ac40750cf278d89eb25d9))
* **runtime:** send route sets per session ([f2c4279](https://github.com/agync/tendril/commit/f2c4279e8b785c65db2236098ccd0acfe1eaee31))
* **runtime:** settle races between closes ([afdac39](https://github.com/agync/tendril/commit/afdac39ad25da5f1a2ad9d3920def057aa3d34a5))
* **runtime:** tell each call of a pairing failure ([12cee18](https://github.com/agync/tendril/commit/12cee18734ac2dec28d76232192de09f3eae299f))
* **runtime:** tell the peer why a stream is denied ([84a6047](https://github.com/agync/tendril/commit/84a6047a34c48e13dbcf8ff01c36bc9e9f8c52a0))
* **tls:** pass explicit rustls ring provider ([193378f](https://github.com/agync/tendril/commit/193378f736b5b263d3e15bb5cc6f49fd34200e29))
* **web:** accept typed codes, code refusals ([959048c](https://github.com/agync/tendril/commit/959048c74bbe47dd14aa7db2a14251e85b7030ac))
* **web:** check pinnedHost against the URI ([9615711](https://github.com/agync/tendril/commit/96157113c93b325b9a48ccb64e84d371da41f484))
* **web:** keep bursts the page has not read ([199b24c](https://github.com/agync/tendril/commit/199b24c1fc3e5d13e7954056aa8c6ee4a13224c1))
* **web:** keep relay tickets with their relay ([3d1bf98](https://github.com/agync/tendril/commit/3d1bf98011a889ac8be8b126705e396a34270a0d))
* **web:** refuse a dial to a revoked key ([3e883a7](https://github.com/agync/tendril/commit/3e883a701dd5782d74574fc489be93cfb1aa98d2))
* **webtransport:** close a failed dial ([0d6fed6](https://github.com/agync/tendril/commit/0d6fed63661693fb67ea0e1520f14258ecc0627a))
* **webtransport:** close timed out connections ([39856e3](https://github.com/agync/tendril/commit/39856e3f672d56c57a42eeb9fda85da655daf542))
* **webtransport:** limit streams and unread data ([efb54dd](https://github.com/agync/tendril/commit/efb54dd9fe832fb2c5fd077a8feb543e8239ad21))
* **webtransport:** limit unauthenticated peers ([7225511](https://github.com/agync/tendril/commit/722551107cbbb42b4df3a3d3b95645cf63f53292))


### Performance Improvements

* **core:** check x25519 keys without a DH ([6aef91b](https://github.com/agync/tendril/commit/6aef91b4c93dace5a0912dbea7a7b33b1c5157ce))

## [0.5.0](https://github.com/agync/tendril/compare/v0.4.1...v0.5.0) (2026-12-20)


### Features

* **cli:** add groups-v2 commands and peer ops ([3d6861a](https://github.com/agync/tendril/commit/3d6861a4cedf452aad0880af4b72c1c076fe0e9e))
* **core:** add 0x0E/0x0F frames and SessionHello ([64e679c](https://github.com/agync/tendril/commit/64e679c8ffd1e634eece79bc0f6a862ce30e9ff7))
* **core:** add groups-v2 book, grants, and CRL ([aee495f](https://github.com/agync/tendril/commit/aee495ffdcfaef588cb0ab921e04a38b28779a7e))
* **core:** add groups-v2 types, quorum, and epochs ([255d004](https://github.com/agync/tendril/commit/255d0049ea2604c4c98e43e6935ead9887ea7cc7))
* **ffi,bindings:** add groups-v2 native bindings ([371344b](https://github.com/agync/tendril/commit/371344b4e2392005def36586ec5f64e326e64c39))
* **runtime:** add dual relay/P2P and streams ([f9527c9](https://github.com/agync/tendril/commit/f9527c97e851adef61458dc58cfc24ebdd27584f))
* **runtime:** add GroupBook v2 store and secrets ([f9ed233](https://github.com/agync/tendril/commit/f9ed233328b5f8d68716f92640ab166656e1ee1f))
* **runtime:** add GroupPool/Hub v2 admission ([4bd65e2](https://github.com/agync/tendril/commit/4bd65e2081be2866c18c7c041d1c5f15adbcf187))
* **wasm,web:** add observer-only groups-v2 ([3bd5489](https://github.com/agync/tendril/commit/3bd54891176bd5a8d4ea5d0d002b43680ec6c5de))

## [0.4.1](https://github.com/agync/tendril/compare/v0.4.0...v0.4.1) (2026-12-04)


### Bug Fixes

* **ci:** verify release PR xcframework checksum ([31ae7f2](https://github.com/agync/tendril/commit/31ae7f2198fb15d8304cbca05dcd8d8a44f1718d))

## [0.4.0](https://github.com/agync/tendril/compare/v0.3.0...v0.4.0) (2026-12-04)


### Features

* **cli:** add --pairing-out for redacted serve ([f287c8a](https://github.com/agync/tendril/commit/f287c8a6bd62c975e17ca372f718c61d900aece4))
* **overlay:** run the helper IPC on Windows ([6e6ef70](https://github.com/agync/tendril/commit/6e6ef703655db380db37848f7f21121c839ebc39))
* **site:** refresh for 0.3 and meeting pairing ([7a1179d](https://github.com/agync/tendril/commit/7a1179d8166d1801dc306e9546f249bdbe6424b5))
* **store:** add crash-safe sealed state rekeying ([8bd9449](https://github.com/agync/tendril/commit/8bd94497fef015ff65e26e845e0823c0444e075f))


### Bug Fixes

* **cli:** initialize roster under one lock ([a578e71](https://github.com/agync/tendril/commit/a578e71da5594668cf6dc87fe61ae69a6aa1b2ed))
* **runtime:** classify direct pairing by peer IP ([ecd3b22](https://github.com/agync/tendril/commit/ecd3b22afe2264541d226ae5d5bb43cfc22fbf7c))

## [0.3.0](https://github.com/agync/tendril/compare/v0.2.1...v0.3.0) (2026-11-29)


### ⚠ BREAKING CHANGES

* **overlay:** send checked literals to helper
* **runtime:** add iroh://v2 and P2P defaults

### Features

* **bindings:** add meeting pairing bindings ([ed57765](https://github.com/agync/tendril/commit/ed57765e2fd952ee4a569776106c6aa2dd87b2a1))
* **bindings:** expose iroh://v2 across bindings ([a8dc2ad](https://github.com/agync/tendril/commit/a8dc2ada04261e6257e67f9aa025b7460133c9c2))
* **cli,ffi:** add serve_p2p_v2 and D5 defaults ([390f9a6](https://github.com/agync/tendril/commit/390f9a64d5ae4454b835484a352dac364864af50))
* **core:** add iroh://v2 derivation and vectors ([1c10d1e](https://github.com/agync/tendril/commit/1c10d1ee9dac40bbcfaf5d02ada5d22dc3382690))
* **core:** add meeting mailbox derivation ([3437ac4](https://github.com/agync/tendril/commit/3437ac4e84510c28e331dad1b826ef2cdd3c9fa1))
* **core:** add MeetingBook and sas_required ([07387f5](https://github.com/agync/tendril/commit/07387f5de1986e1a5788941abffad3c7aeff9c9f))
* **core:** add shared net classifier module ([c93fbe0](https://github.com/agync/tendril/commit/c93fbe0f894f28ab74da1f56c6fa250035e9427e))
* **ffi:** add meeting calls and bindings ([8516e84](https://github.com/agync/tendril/commit/8516e84bc987de70c47cc6bde644a80f750aebe8))
* **relay:** add delegated meeting tickets ([fdd1719](https://github.com/agync/tendril/commit/fdd171948c64eb782fb48532532b4113d89a337a))
* **runtime:** add iroh://v2 and P2P defaults ([2835400](https://github.com/agync/tendril/commit/28354007e95b5f5e96071f3fdeaca4fb75e9d168))
* **runtime:** add meeting host and client ([c1d3a36](https://github.com/agync/tendril/commit/c1d3a3612e379e767fc309f67ba2d7674efd2037))


### Bug Fixes

* **ci:** publish npm from a local path ([3c0042b](https://github.com/agync/tendril/commit/3c0042b5c986656a707b9faad378575fd1f592ac))
* **overlay:** send checked literals to helper ([cb6bc76](https://github.com/agync/tendril/commit/cb6bc767b1888b5f244dd733406ac092d20d8493))
* **p2p:** filter iroh discovery and cap relays ([1448bef](https://github.com/agync/tendril/commit/1448bef15c02c0be110eeba44a3046ef0b0b5435))
* **runtime:** check wake egress with shared policy ([8221eab](https://github.com/agync/tendril/commit/8221eab871d3dd92f75f87f0751c81e51a034e28))
* **runtime:** use core net classifier ([d9a31e2](https://github.com/agync/tendril/commit/d9a31e29a5e41a42b20ec0ce775bd10f8350f52c))
* **wasm:** align iroh egress with core net ([cffd8b5](https://github.com/agync/tendril/commit/cffd8b53dbe419342cee1bd04aef1248946874f2))
* **webrtc:** filter blocked ICE candidates ([8ec733b](https://github.com/agync/tendril/commit/8ec733bed2bbbbbda6f55d12d59f9bc5a7f9ca34))

## [0.2.1](https://github.com/agync/tendril/compare/v0.2.0...v0.2.1) (2026-11-28)

0.2.0 was tagged but not published. 0.2.1 is the first release of the 0.2 line and also ships every change listed under 0.2.0 below. See `docs/reference/upgrading-0.2.md` for what callers need to change.


### ⚠ BREAKING CHANGES

* **core:** reject CRLs that drop revocations
* **session:** refuse revoked and pending peers
* **pairing:** notify on revoke by default
* **swift:** add TendrilError.refused case
* **ffi:** return -8 when the host refuses

### Features

* **ffi:** return -8 when the host refuses ([93d8fc7](https://github.com/agync/tendril/commit/93d8fc709b9b56ba82a662471d7f36e3790948dc))
* **pairing:** notify on revoke by default ([ce3d1fd](https://github.com/agync/tendril/commit/ce3d1fd149278d553aa8699aa47267feb572432e))
* **session:** refuse revoked and pending peers ([aefef0f](https://github.com/agync/tendril/commit/aefef0f1238f0d1efa16b23d563485e57518daa2))
* **swift:** add TendrilError.refused case ([985ac79](https://github.com/agync/tendril/commit/985ac79be90d9d78b816fae6e98e639d6bebcb63))


### Bug Fixes

* **apple:** make XCFramework build reproducible ([12402d3](https://github.com/agync/tendril/commit/12402d33534f946c8693e4c29c2e004293cf9c07))
* **core:** reject CRLs that drop revocations ([5ea5241](https://github.com/agync/tendril/commit/5ea5241fc244be484d87bf316ca1f569fcb5fc19))

## [0.2.0](https://github.com/agync/tendril/compare/v0.1.0...v0.2.0) (2026-11-28)


### ⚠ BREAKING CHANGES

* **runtime:** name n0 relays and add p2p bind

### Features

* **apple:** add remote SwiftPM and release flow ([2e35dd0](https://github.com/agync/tendril/commit/2e35dd00c7b756f0d612e7957eeeced3bef0477c))
* **bindings:** add verify_route_set to Python and Node ([f178566](https://github.com/agync/tendril/commit/f178566d252c72a2ffe5f453ddf259f7d4ccbcb0))
* **bindings:** report refusals in Python, Node, Web ([7509b52](https://github.com/agync/tendril/commit/7509b52571f225dfb04a49e58f49ca0a9eb8a08f))
* **cli:** add refusal host controls and audit event ([3eb2c9d](https://github.com/agync/tendril/commit/3eb2c9db8c65a8b1215e0b40f02ed132da93b3a0))
* **cli:** record a refusal notice on revoke ([ca80e43](https://github.com/agync/tendril/commit/ca80e43b7d3dfbffcb51014b3c3eb6cff0c126bb))
* **core:** add external ML-DSA and identity v2 ([381d4da](https://github.com/agync/tendril/commit/381d4da10b4a9d0d564c3786136a09e95f74ff74))
* **core:** add low-power policy and LKG affinity ([4a7889b](https://github.com/agync/tendril/commit/4a7889b7a4d16cc01e9eaccf9d33c92aeb72fcc9))
* **core:** add refusal types and limiter ([aee13b8](https://github.com/agync/tendril/commit/aee13b86217de59f9744dff40e306e48d8d2130e))
* **core:** fold held revocations into a roster ([69b88e0](https://github.com/agync/tendril/commit/69b88e01597af0918f9439fb40e0371a07ca4566))
* **core:** refuse known revoked and pending peers ([f6bc094](https://github.com/agync/tendril/commit/f6bc0944152a02067e83e9a269834b8fc9e92271))
* **enroll:** store routes on every surface ([b4d95c0](https://github.com/agync/tendril/commit/b4d95c00621c64a116afdcb7db91fd4871a4cc63))
* **ffi,bindings:** wire power profile & wake ([944979c](https://github.com/agync/tendril/commit/944979ccd8a3b038b264d14198ba0eb550f751d6))
* **ffi:** add custody, extension, and wake ABI ([a266e76](https://github.com/agync/tendril/commit/a266e7620ebf8507fffd1fd9b44d1938a9b0aeb2))
* **ffi:** add session peer id across bindings ([76bd452](https://github.com/agync/tendril/commit/76bd4522cea827aefcbb5426a9d83659f8eb2842))
* **ffi:** expose authenticated refusal ([93f5e23](https://github.com/agync/tendril/commit/93f5e23487950309d8e693fa5c77a71ffc64a416))
* **go:** report routes on enrollment result ([39878c8](https://github.com/agync/tendril/commit/39878c8611ea9dd82b8729c33e45705108967035))
* **go:** return RefusedError for refusals ([76daa12](https://github.com/agync/tendril/commit/76daa12db2f8506046d90e29d7d9c0c48ac2f12f))
* **kotlin:** replay route vectors, set P2P keys ([61f4d22](https://github.com/agync/tendril/commit/61f4d2220d6b5eeaa69c4e7bf075e10886f0e2af))
* **kotlin:** throw TendrilRefusedException ([0298e19](https://github.com/agync/tendril/commit/0298e1913906f6eb91db4f3d1d4da9f05623fd36))
* **mobile,web:** cut mobile & web battery drain ([7de8e3c](https://github.com/agync/tendril/commit/7de8e3c4f69e05866801fb103c1b34b166f7285d))
* **p2p:** add port mapping and bind options ([ea77ef7](https://github.com/agync/tendril/commit/ea77ef78e57277bc4ede1b0bd20ab1a54a3c9f5b))
* **pairing:** return host routes on m2m enrolment ([b4759f1](https://github.com/agync/tendril/commit/b4759f1a9fe1d4a77c7fb2a1f21ed22b6e108365))
* **policy:** order operator routes first, then source ([fd74736](https://github.com/agync/tendril/commit/fd74736ee95ee1431442857a0bdffa8a27931848))
* **relay:** add Cloudflare DO worker and guide ([131f9b8](https://github.com/agync/tendril/commit/131f9b8496c5091326c64ba3b4d13f0c789443d4))
* **relay:** add PaaS config, healthz, and deploy ([9939e3e](https://github.com/agync/tendril/commit/9939e3eaa5028ea6e053a6e09188128d587bf998))
* **relay:** add standby pool and 0-RTT fast-open ([1ba00fb](https://github.com/agync/tendril/commit/1ba00fb1948b828c2527a111e2f20dc2abd6824d))
* **roster:** manage pending host claims ([d59d3c8](https://github.com/agync/tendril/commit/d59d3c8caa73590393f7d218016e542c96395593))
* **runtime:** add low-power listeners & watchers ([d530303](https://github.com/agync/tendril/commit/d53030310e847f01cf3daa68259b888456e63789))
* **runtime:** add reachability, LKG race, & wake ([1a5cd8d](https://github.com/agync/tendril/commit/1a5cd8d64f4a58755be999301098775e5da93ca4))
* **runtime:** classify refusals and half-close ([c6771aa](https://github.com/agync/tendril/commit/c6771aa2aabda221b0c715ee180c5d0b64e13258))
* **runtime:** commit held revocations under one lock ([4e495fa](https://github.com/agync/tendril/commit/4e495fa381fd06f23616e1b8b0af60ceae6cc588))
* **runtime:** name n0 relays and add p2p bind ([e84b99c](https://github.com/agync/tendril/commit/e84b99c3feaaaffd8f722d0fbd0cb6ca913bdff6))
* **runtime:** refuse revoked and pending peers ([ee34165](https://github.com/agync/tendril/commit/ee341653c12052dda3fb36bf20389749d8c97833))
* **runtime:** run the local provider on Windows ([9765c21](https://github.com/agync/tendril/commit/9765c21a887fecbcd5018274544700351b1b61c2))
* **site:** reorder landing sections ([555bf1a](https://github.com/agync/tendril/commit/555bf1a5131a331e9a2c82e1d159dcd51187958a))
* **site:** show groups and pair setups ([7626a93](https://github.com/agync/tendril/commit/7626a93fb9e836cff4cee4752cce94d7be712918))
* **swift:** add configureP2p and route coverage ([bea5878](https://github.com/agync/tendril/commit/bea58785f7b42bb7d99cf70c3b35541421d1eff9))
* **swift:** add SE custody and background APIs ([236fad5](https://github.com/agync/tendril/commit/236fad5c8b1c11ca9c77c47a305794c81e45eec1))
* **swift:** throw TendrilError.refused on refusal ([f8f6aa1](https://github.com/agync/tendril/commit/f8f6aa1b099f04c2a265043482dc82fdab95d00c))
* **wake:** add direct HTTP/2 APNs wake provider ([26520d0](https://github.com/agync/tendril/commit/26520d04c7313eb5e24c5fca75179b7ae61bf14f))
* **web:** multi-route fallback and broker+ws ([dacd7a0](https://github.com/agync/tendril/commit/dacd7a0dd15f9da601e01ba1048ab15dfe2dfa0c))
* **webrtc:** add in-band direct upgrade ([1ed74a9](https://github.com/agync/tendril/commit/1ed74a9f7539170034a5a072f1676d790a964fb8))
* **webtransport:** add opt-in wt direct path ([cdb3f6e](https://github.com/agync/tendril/commit/cdb3f6e0667e795e7c25f1b95e9fadeef81e38ef))


### Bug Fixes

* **bindings:** commit held revocations before group reads ([48def3b](https://github.com/agync/tendril/commit/48def3b542744f241ff5e764b2925d9ef27f2cb9))
* **bindings:** share one revocation fold in Python and Node ([42e5188](https://github.com/agync/tendril/commit/42e518811640c753875e577b4eb07e78d3c97943))
* **bindings:** tidy refusal codes and docs ([1276485](https://github.com/agync/tendril/commit/1276485ea10a9b6f55ca7920ff070eb61622d5a4))
* **cli:** carry held revocations through the shared fold ([e3e53fe](https://github.com/agync/tendril/commit/e3e53fe535d0ae844b2a820bc0a3d2a7afa891e0))
* **core:** make the revocation fold idempotent ([fb45729](https://github.com/agync/tendril/commit/fb457291a773b37958105a0d472b172ef2c71cf0))
* **core:** never let a newer CRL drop a revocation ([90758c3](https://github.com/agync/tendril/commit/90758c300dadf380e60f1ef475e42e93567b5f1e))
* **core:** order held entry folds so a fold is idempotent ([a4a408a](https://github.com/agync/tendril/commit/a4a408aff06f89573ceba3179241ef729a805035))
* **docs:** self-host Cloudflare deploy badge ([65b4933](https://github.com/agync/tendril/commit/65b4933709cba0fcbe890d4b84b3bf3e85d0607b))
* **egress:** block Teredo and local-use NAT64 ([1750128](https://github.com/agync/tendril/commit/1750128752a9989699ab4a3979f3bc2472a206e0))
* **egress:** block Teredo in wt host check ([3275210](https://github.com/agync/tendril/commit/3275210a59431e908e193bb3b879f3db65d7fe0e))
* **egress:** block the Blocked set outside hint dials ([b515e27](https://github.com/agync/tendril/commit/b515e2714b07f38e015b91e41304b3040c2e1ebe))
* **egress:** check direct, overlay and iroh relay dials ([cf7c07c](https://github.com/agync/tendril/commit/cf7c07c2fd6b6b3f532e1772c719de9c0b224920))
* **egress:** close iroh relay policy gaps ([4fb6429](https://github.com/agync/tendril/commit/4fb6429df6a65268b4f79597b24e325e795615cb))
* **ffi:** keep held revocations across reloads ([7d5cc2d](https://github.com/agync/tendril/commit/7d5cc2dcc730f130d4d299c9e96fff8aa88e8b03))
* **ffi:** make endpoint close a terminal hosting state ([9441ad5](https://github.com/agync/tendril/commit/9441ad51a34948250d05836e21d3cb918019b05d))
* **identity:** check host_id at every responder ([b2c2c0e](https://github.com/agync/tendril/commit/b2c2c0eb0be0b047f43f7d2718e9560137ed85ca))
* **identity:** refuse an invalid local host_id ([97e2dc3](https://github.com/agync/tendril/commit/97e2dc3c1f349132f8824f84feb146c39ba6bd05))
* **p2p:** harden surface options and enrol tests ([51ce429](https://github.com/agync/tendril/commit/51ce4290b71d0c51363aa7bffd3d18b0c6a1347d))
* **pairing:** enforce route checks in initiators ([c914187](https://github.com/agync/tendril/commit/c9141875764f5f26f9825d3b5c7c8547b8f8ec42))
* **pairing:** reject a caller pin that disagrees ([69c9374](https://github.com/agync/tendril/commit/69c9374e356c946f25a84d7f915ff326b32b2f44))
* **relay:** bound registration lifetime and keys ([4eac281](https://github.com/agync/tendril/commit/4eac2810cee8a948d3b972284cc2e0ae14ca8454))
* **roster:** keep pending claim ops off entries ([08353c6](https://github.com/agync/tendril/commit/08353c6319b4ee73704923e5d6ca2b6af9f90eb7))
* **roster:** keep pending hosts off their host_id ([b25c1c8](https://github.com/agync/tendril/commit/b25c1c8569dc2c4d2b031364fb8661cda85e18a9))
* **runtime:** gate Unix sockets for Windows ([99d73fc](https://github.com/agync/tendril/commit/99d73fc2bbcaa6885aaded85d98924f0726fb941))
* **runtime:** persist enrol state only on change ([ad32c52](https://github.com/agync/tendril/commit/ad32c52fde4a9f0902ddecd80aa104266de63a79))
* **web:** order WebRTC E2E ping before data ([2de09d7](https://github.com/agync/tendril/commit/2de09d711792a80cc4740aa1e7796260a894c272))
* **web:** redact raw URL echoes in dial errors ([e569523](https://github.com/agync/tendril/commit/e569523111ef80d727ddd5d7f935acad41da5f94))

## 0.1.0 (2026-11-24)


### ⚠ BREAKING CHANGES

* **pairing:** add multi-route pairing URIs
* **groups:** SessionEvent, SessionAction and V2SessionAction gain new variants. V2InnerFrame::Frame.payload is now Zeroizing<Vec<u8>>. SessionHello gains a groups field that pre-groups peers reject.

### Features

* **bindings:** add Go cgo binding and tests ([bb4b5e2](https://github.com/agync/tendril/commit/bb4b5e28a728c8961f4210f93677231e0bb1422f))
* **bindings:** add Python PyO3 and Node N-API ([49864a5](https://github.com/agync/tendril/commit/49864a5bcc16f92672b0604378e698da71561722))
* **bindings:** add v2 and relay auth to C-ABI ([8bafa0d](https://github.com/agync/tendril/commit/8bafa0dbf62c171d47bc2ba62edc47ce8a1bccbc))
* **bindings:** expose m2m enrollment in all sdks ([d7a8820](https://github.com/agync/tendril/commit/d7a88203307fc1ccb3a30fe474da6416b5ea807b))
* **bindings:** support hybrid pq in runtime/sdks ([5ef999c](https://github.com/agync/tendril/commit/5ef999c17ea0b15061dc2f87d61c62db7eaa7849))
* **bindings:** wire p2p-iroh into FFI and SDKs ([7d3263d](https://github.com/agync/tendril/commit/7d3263da77a09901cc896d553dc5d7e1cd5e2dd0))
* **cli,ffi:** add relay auth, v2, and wake ([0a24ed4](https://github.com/agync/tendril/commit/0a24ed445922f2875249ec468fbf61105676d643))
* **cli:** add cli, conformance peer, and docs ([3db6904](https://github.com/agync/tendril/commit/3db69040df505b5e3eaa8f7ba6038bd1dd1975d3))
* **cli:** add embedded relay and path flags ([85df399](https://github.com/agync/tendril/commit/85df39969cda60d2c2c9d0587ae8180a529fb722))
* **core:** add HKDF P2P identity seed derivation ([5a74db1](https://github.com/agync/tendril/commit/5a74db1089508f541ed279a4e042cd51b7fec4d0))
* **core:** add hybrid pq noise xxhfs and mldsa65 ([1ce0a49](https://github.com/agync/tendril/commit/1ce0a49412b5564b4089b476ebaeab01a1b18662))
* **core:** add relay auth, PAKE pad, v2 vectors ([e4a5ea8](https://github.com/agync/tendril/commit/e4a5ea888254780945bec9e93e488dd47812e4e8))
* **core:** add roster relay hint updates ([76d4ec4](https://github.com/agync/tendril/commit/76d4ec4fe401d4495d4678004adbee0b2b9b726e))
* **core:** add sans-io state machines and policy ([9345608](https://github.com/agync/tendril/commit/934560817fb5e24c27242d98a2d5518f6f07547b))
* **core:** add v2 session control send helpers ([b86b6cb](https://github.com/agync/tendril/commit/b86b6cb7e03a4ad6aeb9148717744cd59c61fdaf))
* **core:** add Wire v2 and Relay v2 primitives ([5a24465](https://github.com/agync/tendril/commit/5a24465521453494663d09764961916cb6b7a401))
* **core:** implement m2m enrollment and burn log ([bc7bbb1](https://github.com/agync/tendril/commit/bc7bbb147f08de64e17579e99d45d708b93183d5))
* **core:** pin signing key of code-paired peers ([18d72a1](https://github.com/agync/tendril/commit/18d72a19a360501f1c9d07353b4a4098ac1c9602))
* **ffi:** add tendril-ffi C ABI crate and header ([6e1f278](https://github.com/agync/tendril/commit/6e1f2784c70a7f964d731b88cd9a8a7deec9518d))
* **ffi:** serve relay sibling links from hub ([0a6cbc3](https://github.com/agync/tendril/commit/0a6cbc3183e6f3c8a5e3c1ae9f749c9daf2d01f0))
* **go:** add group bindings ([7b0073d](https://github.com/agync/tendril/commit/7b0073d513ae9e7fd1f7218a5faab5886dbd7d72))
* **go:** add pairing URI and route calls ([06b7f99](https://github.com/agync/tendril/commit/06b7f9996a2022a134799076e278763645a0c3ea))
* **groups:** add small peer mesh groups ([03d9ef5](https://github.com/agync/tendril/commit/03d9ef577a327474f0f29274909722a41fed8fa4))
* **groups:** link group siblings over relays ([54da009](https://github.com/agync/tendril/commit/54da00997e5f22ef9ebdaef2227e6b5dbdf39e23))
* **groups:** sealed runtime state for mobile ([3bdb6b1](https://github.com/agync/tendril/commit/3bdb6b112eb3bd14ae9db36061098367ddc91a8f))
* **kotlin:** add group JNI bindings ([328edc9](https://github.com/agync/tendril/commit/328edc9dab151ba50587ea118d403c8e0fc1b2d5))
* **kotlin:** add pairing URI and route calls ([6708faa](https://github.com/agync/tendril/commit/6708faa69917c91f73e7bb79ae74aafa85ac7d49))
* **mobile:** add kotlin jni and swift wrappers ([6216184](https://github.com/agync/tendril/commit/6216184adc306ffdacc90a0d653e0fb8e3659f30))
* **node:** add group bindings ([f900801](https://github.com/agync/tendril/commit/f90080149e4b26dccf51c7da5235c43855271946))
* **node:** add pairing URI and route APIs ([2ad2ca4](https://github.com/agync/tendril/commit/2ad2ca4fc375b26925bb42627d92be08008f9203))
* **node:** add Wire v2 and transport config ([0bc2e5d](https://github.com/agync/tendril/commit/0bc2e5d236db80d16819c9b6f5c9126be38a9b5d))
* **pairing:** add multi-route pairing URIs ([e0cf199](https://github.com/agync/tendril/commit/e0cf19941f900ebba95b8a9bfa4082e0e9cba5c5))
* **python:** add group bindings ([4b36f75](https://github.com/agync/tendril/commit/4b36f755c500bdc3fe9cfc37a8a0892a2d33769b))
* **python:** add pairing URI and route APIs ([0557eeb](https://github.com/agync/tendril/commit/0557eebcd20c146848a412ea2de6973cba25b9f6))
* **python:** add relay auth, v2, and wake ([21c57e2](https://github.com/agync/tendril/commit/21c57e2f4b0e718277ab0f6c468615ed96ca50f1))
* **relay,runtime:** add auth, v2 router, harden ([2c104bc](https://github.com/agync/tendril/commit/2c104bc4c3f603975a9437924c09abb02a895b67))
* **relay:** add relay v1 spec and wss server ([e463669](https://github.com/agync/tendril/commit/e463669b607ef535feda8f3a5fea8c55367e2366))
* **runtime:** add /v2/relay and Wire v2 drivers ([00dd2f0](https://github.com/agync/tendril/commit/00dd2f0b6fa28aebf7a90441089883bf7c4b6bfa))
* **runtime:** add optional WakeProvider subsystem ([776eac3](https://github.com/agync/tendril/commit/776eac38ad379935df6937fb5750275ef85b9cef))
* **runtime:** add PeerID rate limit and P2P dial ([9a27595](https://github.com/agync/tendril/commit/9a2759576050f031cad571e6598a978812bbb1d5))
* **runtime:** add runtime and path providers ([67006d0](https://github.com/agync/tendril/commit/67006d0c1f20d3eda18ba303314b74fcd70de655))
* **runtime:** add six-rung path providers ([2958348](https://github.com/agync/tendril/commit/2958348884544f184583107a0b924a5c5dc30953))
* **runtime:** wire m2m enrollment in cli and ffi ([51d08de](https://github.com/agync/tendril/commit/51d08def4f71237217c51d728f026dcbe11290ab))
* **site:** add small peer groups ([ab0237a](https://github.com/agync/tendril/commit/ab0237a196ec464eb575604229cdedec84f2932a))
* **site:** add the landing page and docs site ([c6284f3](https://github.com/agync/tendril/commit/c6284f3067f0134797214873276409902ece9249))
* **site:** show seamless pairing ([542ab19](https://github.com/agync/tendril/commit/542ab19729b2389f9316aa44f292fda063f38d55))
* **spec:** freeze v1 specs and conformance vectors ([6699f42](https://github.com/agync/tendril/commit/6699f420ace1d24540267ccbfec0bef0db9fdf02))
* **swift:** add pairing URI and route calls ([a688818](https://github.com/agync/tendril/commit/a688818336c15a934e4a369af072c2203ac7b1e1))
* **swift:** add TendrilGroup ([845e65b](https://github.com/agync/tendril/commit/845e65bd2f2ca9e1c7502d82e8134e9c030328bc))
* **vectors:** update pq vectors and go verifier ([0f5a776](https://github.com/agync/tendril/commit/0f5a776f79fe341fa6f862e44df188874c262b8d))
* **wasm,web:** add v2, relay auth, and p2p ([e0742ff](https://github.com/agync/tendril/commit/e0742ffe8a65b1274adb24450e6d7d133a075c6c))
* **wasm:** add tendril-wasm sans-io core crate ([c6e8ef6](https://github.com/agync/tendril/commit/c6e8ef6d37dd1b0b1d2a6f5190449cba4797b3f3))
* **web:** add multi-route pairing ([70a9e35](https://github.com/agync/tendril/commit/70a9e35fb2db1dae52dd216b95c1192efacbbe72))
* **web:** add opt-in WASM iroh browser transport ([50b62a5](https://github.com/agync/tendril/commit/50b62a53659cd0d5973b1e980d08f9892d10d9c8))
* **web:** add TendrilWebGroup ([fd80308](https://github.com/agync/tendril/commit/fd803084d98f74eaaa78a05dc640ce235abddb59))
* **web:** add web sdk, demo app, and chrome e2e ([17bd2ff](https://github.com/agync/tendril/commit/17bd2ff8be5e00f118195d79a6a814db311967c5))


### Bug Fixes

* **audit:** fix utf8 host check and p2p pre-cap ([9d63531](https://github.com/agync/tendril/commit/9d635315980a7de7710ea1a69a6c7ff0dab196cc))
* **audit:** fold minor review hardening notes ([6be53ca](https://github.com/agync/tendril/commit/6be53cac764613f282488cf5a5632bfc307535a0))
* **audit:** resolve batch 2a review findings ([9b58df7](https://github.com/agync/tendril/commit/9b58df7d52e7f4c99d4f13f340540bd687e0c3cd))
* **bindings:** address maintainer review findings ([ccb43ad](https://github.com/agync/tendril/commit/ccb43ad965b73a133f79a9df18159ca0e19f138e))
* **bindings:** address phase 4 review findings ([04db69b](https://github.com/agync/tendril/commit/04db69bcc1dfc3a3f3b723abc0673d6695c5c57b))
* **bindings:** harden node, go, mobile, and jni ([ea7abe2](https://github.com/agync/tendril/commit/ea7abe2882b2e33b352f89c03ec0bd564b79b775))
* **bindings:** lock roster commits, gate v1 dial ([36f4f75](https://github.com/agync/tendril/commit/36f4f75ee2e258878be7b114ee7269da486f9a35))
* **bindings:** polish node/py v2 and wake tests ([caec48a](https://github.com/agync/tendril/commit/caec48adb4b15e805d2fe9bc4fbade38e3552e73))
* **bindings:** zeroize mobile jni and keychain mem ([aa96e74](https://github.com/agync/tendril/commit/aa96e74794d9708cabd894ff6f0fc43f9f4e52f9))
* **ci:** fix ndk awk, macos cert, release target ([791f3c2](https://github.com/agync/tendril/commit/791f3c2c9107137c5a2dd251470b34dc4aa694a0))
* **cli:** allow leading hyphen in b64url args ([3957d9a](https://github.com/agync/tendril/commit/3957d9a4b839ed00392ac48083e1c6a254226eb7))
* **cli:** fail closed on roster store errors ([e62c924](https://github.com/agync/tendril/commit/e62c924fabe5b8d56057a3cdf42c7ec3597f1764))
* **cli:** harden revocation, files, p2p, v2 ([045fb97](https://github.com/agync/tendril/commit/045fb9799687296e085a467c23665bae6a9280ce))
* **core:** apply phase 1 review hardening notes ([32cd018](https://github.com/agync/tendril/commit/32cd018349a6c487f9045342976e169636e45ed9))
* **core:** close stamp race, crl, and key gaps ([657c683](https://github.com/agync/tendril/commit/657c683747a5656aaea9c826b5c4993de10b1fd7))
* **core:** enforce ancestor path bounds on grants ([000a0c8](https://github.com/agync/tendril/commit/000a0c84b03c56698c92b51d877330d85db9d7ba))
* **core:** harden dh, crl, rekey, rotation, jcs ([e0fa8cc](https://github.com/agync/tendril/commit/e0fa8cc8c9b22a38f33b84d4f0de74ca3c89e57a))
* **core:** harden zeroize, paths, and pairing uri ([f89da1d](https://github.com/agync/tendril/commit/f89da1d20cc03f3c3f9074afd12792da96de47ea))
* **core:** match canonical CRL ids, gate v1 floor ([d9cd88c](https://github.com/agync/tendril/commit/d9cd88cc73b2c61852fcd1f0ec47af2a50ca316b))
* **core:** pad pair responses to handshake buckets ([3189f9c](https://github.com/agync/tendril/commit/3189f9cac3d6d44c1c1b3698bc5bb5e1a7d90154))
* **core:** scope local CRLs, guard rotation/floors ([b61aae5](https://github.com/agync/tendril/commit/b61aae5acd4d1eda7c2cb9cf5a2440071c0589da))
* **core:** split PAKE msg1, pad msg3, bound caches ([6d12565](https://github.com/agync/tendril/commit/6d12565553859cda6e31aedb83430813f197b618))
* **ffi,go:** enforce Roster methods and read sync ([280900b](https://github.com/agync/tendril/commit/280900b0cf571cf090e9d0e1e4532494ff518f7c))
* **ffi:** bound group accept lock wait by deadline ([90da308](https://github.com/agync/tendril/commit/90da308bca4039aa200af8383160428148fca7a5))
* **ffi:** close router race and align FFI docs ([4bb7fdb](https://github.com/agync/tendril/commit/4bb7fdbf1ff44f685235d8336c7a582f82870b47))
* **ffi:** harden persistence, locking, and routing ([5a05b40](https://github.com/agync/tendril/commit/5a05b40d41c7c1afeafbb300d52accd3b2c3c4d2))
* **ffi:** serialize roster writes under store lock ([8766383](https://github.com/agync/tendril/commit/87663834902b19e7c1e19102ebf3d8f15116cd04))
* **ffi:** set android soname and 16k alignment ([bc9b1f0](https://github.com/agync/tendril/commit/bc9b1f0362bb6d8cf938a3ddcddee87e1fd49366))
* **groups:** bind root CRL authority to root key ([cd1d4c5](https://github.com/agync/tendril/commit/cd1d4c58c8325337335a9fb9e04699a0b76651e9))
* **groups:** cap first-contact pins per peer ([2b9e13d](https://github.com/agync/tendril/commit/2b9e13dff294b296996a9774004d7638f6f53b96))
* **groups:** commit bootstrap secrets on kept path ([bf3e9d0](https://github.com/agync/tendril/commit/bf3e9d0e347784c3d727c62d27cd22d2690120eb))
* harden pre-auth, relay host, and cli checks ([5b192b4](https://github.com/agync/tendril/commit/5b192b49f5b086dda038fc0912d94d812cd2c758))
* **hardening:** close p3 audit items and notes ([573e367](https://github.com/agync/tendril/commit/573e36714cd034d2ff66737ec0be9f04a52b627a))
* **pairing:** gate unpinned host pins on sas ([db12878](https://github.com/agync/tendril/commit/db128788c8349b8c6c1d35e48cbf472a060ab5bd))
* polish web tick, cli ticket perms, docs ([10123a0](https://github.com/agync/tendril/commit/10123a0bc8562136f454bf66f7e9a1b5d933082f))
* **relay:** harden proxy, v1 sockets, key files ([c0121e3](https://github.com/agync/tendril/commit/c0121e36890d8c69e970e539b69ec5cecc13fa77))
* **relay:** harden rate limits, tls, and urls ([20c7511](https://github.com/agync/tendril/commit/20c75115e373d398cd2bb46fb3f33d254e551027))
* resolve hybrid pq review findings ([e6621dd](https://github.com/agync/tendril/commit/e6621dd4747fdb6cc70a42b73123792afca3cf27))
* **runtime:** enforce PeerID and P2P pair policy ([d0333ae](https://github.com/agync/tendril/commit/d0333aeb10fbe422e1886a5255a7a9334be394ff))
* **runtime:** fix lock order, uaf, and store ([073e1f5](https://github.com/agync/tendril/commit/073e1f50be5094dd413917f454b68c06c0405723))
* **runtime:** harden p2p privacy, policy, and cli ([0caffbd](https://github.com/agync/tendril/commit/0caffbdbba70a6bd50f6145c98394140eeac34ef))
* **runtime:** isolate router and live revocation ([1d91687](https://github.com/agync/tendril/commit/1d916877beb996468e6258c72f60b02c5dd27e67))
* **runtime:** normalize broker ws url validation ([3e61632](https://github.com/agync/tendril/commit/3e6163274ba9cbf0e9f7562c3fdf605696ab6f31))
* **runtime:** persist fork revokes, free PAKE lock ([edb850c](https://github.com/agync/tendril/commit/edb850cfc941ade01e223d38d6fbfa267c07de62))
* **runtime:** pin relay DNS, gate private relays ([6b38f19](https://github.com/agync/tendril/commit/6b38f1912ba9c5f47611f347b835886bba5d65d3))
* **runtime:** preflight v1 wire floor before dial ([4736fa8](https://github.com/agync/tendril/commit/4736fa8bddf905f23ae455cee9cdd9919bc988b5))
* **runtime:** retry accepts, cap per-key half-open ([2438d6e](https://github.com/agync/tendril/commit/2438d6e66c4a954a1a356156bfa3393c599add11))
* **runtime:** split session locking and ffi state ([61e513b](https://github.com/agync/tendril/commit/61e513b25fc598872b4ff8eb9a87087ca9686539))
* **site:** use the new package names ([a75715a](https://github.com/agync/tendril/commit/a75715ae7fae4070c6eaff9d50efd82b016bb636))
* **swift:** fix Swift 6 FFI and testing build ([7fe22fc](https://github.com/agync/tendril/commit/7fe22fcccc7af8ff4fd2e2c4adaf40396d7688e5))
* **test:** ignore foreign loopback connections ([6c03570](https://github.com/agync/tendril/commit/6c03570edfc38c49cde0275cb55097a752969845))
* **wasm,web:** zeroize exports and preserve host ([8d6247b](https://github.com/agync/tendril/commit/8d6247b5eaeecf0a469f64259f59a1bd986d5fe4))
* **wasm:** fail closed on token without relay ([35c19ee](https://github.com/agync/tendril/commit/35c19eea1a61abe3f59143a356e3961abbec1fa3))
* **wasm:** harden relay, v2, and memory handling ([e99991c](https://github.com/agync/tendril/commit/e99991c14249ba5f829867beed2d34343fed54af))
* **web:** coalesce group audit events ([a5f4ef2](https://github.com/agync/tendril/commit/a5f4ef280de66b787ae01e3c72a3d81334c84ebb))
* **web:** harden relay host, vault, demo, types ([70eb16b](https://github.com/agync/tendril/commit/70eb16b67c599b789949a7451c8880e4ae12a703))
* **web:** harden sdk, relay stream, demo, and docs ([9f3927d](https://github.com/agync/tendril/commit/9f3927d64e6e6cb9d21cc96b1f967bdbf44e054f))
* **web:** resolve iroh close race and lazy load ([d252545](https://github.com/agync/tendril/commit/d25254530ad3dcb70799754005e5325e54ba5b3f))
* **web:** warm iroh WASM before timeout and gzip ([7749dc9](https://github.com/agync/tendril/commit/7749dc97cdd5666de45067dd39e6f51fbf5cc1ad))
