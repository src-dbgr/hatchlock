# Changelog

## [2.5.0](https://github.com/src-dbgr/hatchlock/compare/v2.4.1...v2.5.0) (2027-01-02)


### Features

* **sync:** add one sync cycle through the exchange folder ([#183](https://github.com/src-dbgr/hatchlock/issues/183)) ([95c07b5](https://github.com/src-dbgr/hatchlock/commit/95c07b545993f25eabc9a33337c4d0c092dacf39))
* **sync:** ask about every new computer that syncs the vault ([#204](https://github.com/src-dbgr/hatchlock/issues/204)) ([7556a24](https://github.com/src-dbgr/hatchlock/commit/7556a24a1996b234218fc9bf9359c1d772dd5c47))
* **sync:** confirm unlock methods that other devices changed ([#188](https://github.com/src-dbgr/hatchlock/issues/188)) ([b2e0e18](https://github.com/src-dbgr/hatchlock/commit/b2e0e18b8ecfa7fe6e51e16ed9f8bb9049a5281a))
* **sync:** decide about another computer's re-key in the web app ([#221](https://github.com/src-dbgr/hatchlock/issues/221)) ([639dd13](https://github.com/src-dbgr/hatchlock/commit/639dd13bfe32819f9ed38dd11d4db3592bbf0388))
* **sync:** decide about the re-key of another computer over the API ([#220](https://github.com/src-dbgr/hatchlock/issues/220)) ([e3072ed](https://github.com/src-dbgr/hatchlock/commit/e3072ed14eaf1e9247156c4ad6c483035dfd6523))
* **sync:** decide over the API on unlock methods from other computers ([#201](https://github.com/src-dbgr/hatchlock/issues/201)) ([0b88260](https://github.com/src-dbgr/hatchlock/commit/0b88260514e1d0349ec1d3e6eccbdd91ca0a490e))
* **sync:** join a synced vault from its folder ([#194](https://github.com/src-dbgr/hatchlock/issues/194)) ([a2227c7](https://github.com/src-dbgr/hatchlock/commit/a2227c7660dc4de9a64c5c52293cd364017f98e3))
* **sync:** join a synced vault over the API ([#200](https://github.com/src-dbgr/hatchlock/issues/200)) ([600861c](https://github.com/src-dbgr/hatchlock/commit/600861caf0cb4a76aaeb438427b18a39f89c063f))
* **sync:** keep the sync index beside the local configuration ([#180](https://github.com/src-dbgr/hatchlock/issues/180)) ([d65b069](https://github.com/src-dbgr/hatchlock/commit/d65b06941e6c76b3d179f34fb04b85644a9cae9b))
* **sync:** let the user pick one of two re-keys ([#219](https://github.com/src-dbgr/hatchlock/issues/219)) ([e896301](https://github.com/src-dbgr/hatchlock/commit/e896301c1aa8870050428d92acabf8b357632c81))
* **sync:** look at the sync folder without holding the vault ([#198](https://github.com/src-dbgr/hatchlock/issues/198)) ([24b3bbe](https://github.com/src-dbgr/hatchlock/commit/24b3bbeeafab6ea32834a5e153ba88572d772d15))
* **sync:** make this device's snapshot ([#175](https://github.com/src-dbgr/hatchlock/issues/175)) ([d84e29b](https://github.com/src-dbgr/hatchlock/commit/d84e29bdd748a87c0053b649b4923cf193cb1246))
* **sync:** merge the snapshots of the other devices ([#178](https://github.com/src-dbgr/hatchlock/issues/178)) ([6482fe7](https://github.com/src-dbgr/hatchlock/commit/6482fe7ec5da67fae4b56dc8488fb4c60a82acec))
* **sync:** notice a vault folder that is synced already ([#191](https://github.com/src-dbgr/hatchlock/issues/191)) ([294ee87](https://github.com/src-dbgr/hatchlock/commit/294ee87ac06f9ef405def54a7aa1e08958072b7d))
* **sync:** open a re-keyed snapshot and preview what taking it over would do ([#215](https://github.com/src-dbgr/hatchlock/issues/215)) ([b0d5195](https://github.com/src-dbgr/hatchlock/commit/b0d5195990b6c47b68c883048ed1fb8953f1db48))
* **sync:** pause while another computer seems to have re-keyed the vault ([#214](https://github.com/src-dbgr/hatchlock/issues/214)) ([9b092ee](https://github.com/src-dbgr/hatchlock/commit/9b092ee20748f03e6dc8a6c5a7dc22098670fd6c))
* **sync:** re-key a vault that syncs ([#222](https://github.com/src-dbgr/hatchlock/issues/222)) ([82a5cff](https://github.com/src-dbgr/hatchlock/commit/82a5cfffd481fcb16e13c8ff1e4a14e2d5b47e02))
* **sync:** read and write the exchange folder ([#170](https://github.com/src-dbgr/hatchlock/issues/170)) ([d1758d1](https://github.com/src-dbgr/hatchlock/commit/d1758d18ed4617d52cc1f6a796ebeca4af26ee9d))
* **sync:** record a re-key in the sync state of the vault ([#211](https://github.com/src-dbgr/hatchlock/issues/211)) ([e7a1a18](https://github.com/src-dbgr/hatchlock/commit/e7a1a18e0c265e0a385b4cadfcb5d0484327a3f4))
* **sync:** refuse a re-key while the vault syncs ([#181](https://github.com/src-dbgr/hatchlock/issues/181)) ([bfc4385](https://github.com/src-dbgr/hatchlock/commit/bfc4385df61ec8699312f9cca12b70376bf5fd36))
* **sync:** remember locally how far a synced vault got ([#173](https://github.com/src-dbgr/hatchlock/issues/173)) ([27a25af](https://github.com/src-dbgr/hatchlock/commit/27a25af5f012504274150fa18e521eadc450fe7c))
* **sync:** remove another computer from the sync ([#206](https://github.com/src-dbgr/hatchlock/issues/206)) ([9b99c37](https://github.com/src-dbgr/hatchlock/commit/9b99c37ed927f099db50582a152530f77a2d3e8c))
* **sync:** run sync cycles by themselves while a vault is open ([#184](https://github.com/src-dbgr/hatchlock/issues/184)) ([0a2f9fc](https://github.com/src-dbgr/hatchlock/commit/0a2f9fcaf8f4bcb64a61550f46cc532592df035a))
* **sync:** set folder sync up and keep the device registry ([#176](https://github.com/src-dbgr/hatchlock/issues/176)) ([d14146f](https://github.com/src-dbgr/hatchlock/commit/d14146f451f70042a050098975b0db8632b0cebc))
* **sync:** set up, join and look after the folder sync in the web app ([#202](https://github.com/src-dbgr/hatchlock/issues/202)) ([5184bb6](https://github.com/src-dbgr/hatchlock/commit/5184bb6b271dc6e5b32152d6e636ee2e57dc1d3f))
* **sync:** set up, run and stop the folder sync over the API ([#199](https://github.com/src-dbgr/hatchlock/issues/199)) ([f333ab3](https://github.com/src-dbgr/hatchlock/commit/f333ab38c8269bf9a9d1d01ebec33aaf08ef3eec))
* **sync:** show how the other computers are doing ([#208](https://github.com/src-dbgr/hatchlock/issues/208)) ([4ba23c1](https://github.com/src-dbgr/hatchlock/commit/4ba23c1042e5f11d08fede6d68fe9b77f722e6aa))
* **sync:** show the sync state and refresh lists after a merge ([#197](https://github.com/src-dbgr/hatchlock/issues/197)) ([d155a2c](https://github.com/src-dbgr/hatchlock/commit/d155a2c06b25ea8caf8b8ac7d824704bbec45636))
* **sync:** stop syncing on this computer ([#192](https://github.com/src-dbgr/hatchlock/issues/192)) ([2ff1165](https://github.com/src-dbgr/hatchlock/commit/2ff1165c92175c032a7a75c49db5916dc620f7ed))
* **sync:** sync a vault from the command line ([#205](https://github.com/src-dbgr/hatchlock/issues/205)) ([f268ea2](https://github.com/src-dbgr/hatchlock/commit/f268ea29eafaf0704ae469c73f629155a46bd2a8))
* **sync:** take over the re-key of another computer ([#217](https://github.com/src-dbgr/hatchlock/issues/217)) ([f052215](https://github.com/src-dbgr/hatchlock/commit/f052215e079c9f023148aea655afc0c7d2ac1a58))
* **sync:** unlock with a new master passphrase that another device set ([#190](https://github.com/src-dbgr/hatchlock/issues/190)) ([2bae326](https://github.com/src-dbgr/hatchlock/commit/2bae326a501377671946e92a2a16e69ad9c62033))


### Bug Fixes

* **rekey:** tell the outcome of a re-key that takes longer than a request ([#223](https://github.com/src-dbgr/hatchlock/issues/223)) ([9fdc974](https://github.com/src-dbgr/hatchlock/commit/9fdc974c9556dc025228ca7de4e135538f52d53a))
* say what the leak check covers and print the address on a terminal ([#169](https://github.com/src-dbgr/hatchlock/issues/169)) ([575fcce](https://github.com/src-dbgr/hatchlock/commit/575fcce14331a9503e698408a72c6c3f69dfe313))
* **sync:** derive the snapshot key only after a file is copied ([#196](https://github.com/src-dbgr/hatchlock/issues/196)) ([73c9d2f](https://github.com/src-dbgr/hatchlock/commit/73c9d2faa3ab2480976128b58a30c2496f508251))
* **sync:** keep this computer's sync files when a vault is renamed ([#174](https://github.com/src-dbgr/hatchlock/issues/174)) ([fdb0e69](https://github.com/src-dbgr/hatchlock/commit/fdb0e6938f619268795254d9acfb51ed8add7ee5))
* **sync:** let a lock end the wait for a join, and other computers not delay the auto-lock ([#203](https://github.com/src-dbgr/hatchlock/issues/203)) ([f555765](https://github.com/src-dbgr/hatchlock/commit/f55576515edd4e397919ab238ff412004600b6c3))
* **sync:** wait longer after a cycle that ended with an error ([#189](https://github.com/src-dbgr/hatchlock/issues/189)) ([a8f9ad2](https://github.com/src-dbgr/hatchlock/commit/a8f9ad20cbd1d80b8cdbdd563d4926fecff22877))
* **vault:** fill the card hint of an entry merged from a copy without hints ([#179](https://github.com/src-dbgr/hatchlock/issues/179)) ([10e5f21](https://github.com/src-dbgr/hatchlock/commit/10e5f21511a77796c213c1f44d493519d871f25a))
* **vault:** keep a changed setting when a conflict copy is merged ([#177](https://github.com/src-dbgr/hatchlock/issues/177)) ([0f0bed5](https://github.com/src-dbgr/hatchlock/commit/0f0bed5991bae2b20dec1ac5c0277e1289b51497))
* **vault:** keep a vault openable when it is re-keyed with an entry from the end of time ([#210](https://github.com/src-dbgr/hatchlock/issues/210)) ([7f4726f](https://github.com/src-dbgr/hatchlock/commit/7f4726f221eedfcee26030f7efd6f1e57daac768))
* **vault:** move only the merged conflict copy to the trash ([#168](https://github.com/src-dbgr/hatchlock/issues/168)) ([5ba3c6b](https://github.com/src-dbgr/hatchlock/commit/5ba3c6b46b40c41765a6791bce0e779a0e9b5ebf))
* **web:** ask for the text of a new secret note ([#193](https://github.com/src-dbgr/hatchlock/issues/193)) ([b133f33](https://github.com/src-dbgr/hatchlock/commit/b133f33da4ac81d7dc7957876bc27d5d33132752))
* **web:** do not overwrite a field that was changed elsewhere meanwhile ([#195](https://github.com/src-dbgr/hatchlock/issues/195)) ([c08edde](https://github.com/src-dbgr/hatchlock/commit/c08edde54840960d66fc53e023f4b789e9deae41))
* **web:** do not overwrite an entry that was changed elsewhere meanwhile ([#185](https://github.com/src-dbgr/hatchlock/issues/185)) ([73b7867](https://github.com/src-dbgr/hatchlock/commit/73b7867361645960588261b8a3452efefe547401))
* **web:** finish ignoring answers of an earlier session ([#213](https://github.com/src-dbgr/hatchlock/issues/213)) ([c1911c3](https://github.com/src-dbgr/hatchlock/commit/c1911c32f7e81b8be63606778a291eaa44b8a5d2))
* **web:** ignore answers to requests of an earlier session ([#212](https://github.com/src-dbgr/hatchlock/issues/212)) ([4e3232a](https://github.com/src-dbgr/hatchlock/commit/4e3232a9df6d9bc5b2852393138b4d4c9990ecdb))
* **web:** keep all of a long new note that is no longer to be secret ([#187](https://github.com/src-dbgr/hatchlock/issues/187)) ([fd3619b](https://github.com/src-dbgr/hatchlock/commit/fd3619b8dd90c1e75d992fad4628bff96ff65fcc))
* **web:** keep the message that the app stopped when an answer arrives late ([#209](https://github.com/src-dbgr/hatchlock/issues/209)) ([df782de](https://github.com/src-dbgr/hatchlock/commit/df782deb46459025e0b78a3ed5fb31dbe7dcfa28))
* **web:** keep the visible notes when a secret note is unmarked ([#186](https://github.com/src-dbgr/hatchlock/issues/186)) ([19d4cc0](https://github.com/src-dbgr/hatchlock/commit/19d4cc0836e37da344b8162d2c1b145eb09ec31f))
* **web:** load the trash and the list of vaults again after a second start ([#216](https://github.com/src-dbgr/hatchlock/issues/216)) ([eb49abf](https://github.com/src-dbgr/hatchlock/commit/eb49abf9bebd76c90c5d2208e00c888030b68260))
* **web:** say in the user's language that a copy to merge is unfinished ([#172](https://github.com/src-dbgr/hatchlock/issues/172)) ([7c5af7d](https://github.com/src-dbgr/hatchlock/commit/7c5af7d37e7e57754064df88d70b2e7638e76712))
* **web:** try the keep-alive again soon after it failed ([#207](https://github.com/src-dbgr/hatchlock/issues/207)) ([cee9b95](https://github.com/src-dbgr/hatchlock/commit/cee9b95dbde92b8063eb5f441339306193b16f51))


### Performance

* **sync:** find the source of a copied attachment without trying all others ([#218](https://github.com/src-dbgr/hatchlock/issues/218)) ([8ba00dd](https://github.com/src-dbgr/hatchlock/commit/8ba00ddfe1747d59cc221749782bafddb1104c62))

## [2.4.1](https://github.com/src-dbgr/hatchlock/compare/v2.4.0...v2.4.1) (2026-12-29)


### Bug Fixes

* **health:** refuse an incomplete Pwned Passwords file ([#166](https://github.com/src-dbgr/hatchlock/issues/166)) ([5ed0c91](https://github.com/src-dbgr/hatchlock/commit/5ed0c9105345db25c93a4d09422d3e56e326a92d))
* **sync:** move a conflict copy to the trash only while nobody has it open ([#159](https://github.com/src-dbgr/hatchlock/issues/159)) ([4b1347e](https://github.com/src-dbgr/hatchlock/commit/4b1347e4f9358ed5572e57433ddd138ba4f9794e))
* **vault:** use one lock for a vault whatever the case of its name ([#165](https://github.com/src-dbgr/hatchlock/issues/165)) ([2748df4](https://github.com/src-dbgr/hatchlock/commit/2748df4ec42c1f1c8d7a3f65153c61b41f9f26c5))
* **web:** ask for a lock again if it is not answered ([#160](https://github.com/src-dbgr/hatchlock/issues/160)) ([0cab374](https://github.com/src-dbgr/hatchlock/commit/0cab374188cbe19046a2defa0d42f9d96c4b996e))
* **web:** ask nothing for a screen that is gone ([#167](https://github.com/src-dbgr/hatchlock/issues/167)) ([3d1ab14](https://github.com/src-dbgr/hatchlock/commit/3d1ab14145f7c03b83f73956700144d70442d9e0))
* **web:** keep answering the open tab during a long operation ([#164](https://github.com/src-dbgr/hatchlock/issues/164)) ([8eec61c](https://github.com/src-dbgr/hatchlock/commit/8eec61cd2facc4cb890d7f5296b37d88b0b827f7))
* **web:** remember the Pwned Passwords file across starts ([#161](https://github.com/src-dbgr/hatchlock/issues/161)) ([1949efb](https://github.com/src-dbgr/hatchlock/commit/1949efb7bd3f4875dd0d454fff5ef0d3c9317ace))

## [2.4.0](https://github.com/src-dbgr/hatchlock/compare/v2.3.0...v2.4.0) (2026-12-28)


### Features

* check new passphrases against the Pwned Passwords file ([#144](https://github.com/src-dbgr/hatchlock/issues/144)) ([bfc52f7](https://github.com/src-dbgr/hatchlock/commit/bfc52f70e041a4531ab0ff55a03c7ea1ff5044a0))
* **start:** show why the app refuses to start when the JVM is weakened ([#142](https://github.com/src-dbgr/hatchlock/issues/142)) ([cd3c6a2](https://github.com/src-dbgr/hatchlock/commit/cd3c6a2d17797227d9785719ed5b1d3cfac02101))
* **sync:** merge conflict copies of a vault ([#152](https://github.com/src-dbgr/hatchlock/issues/152)) ([7e35fbc](https://github.com/src-dbgr/hatchlock/commit/7e35fbc28057efc62810c5aca65ff45a12f16942))
* **web:** serve the app on http://localhost from both loopback addresses ([#141](https://github.com/src-dbgr/hatchlock/issues/141)) ([dbd33e1](https://github.com/src-dbgr/hatchlock/commit/dbd33e1e024de89da4b227904acc9a6f97b1cc45))


### Bug Fixes

* **web:** create the vault with the key file the user saved ([#153](https://github.com/src-dbgr/hatchlock/issues/153)) ([ec40b68](https://github.com/src-dbgr/hatchlock/commit/ec40b686332e7266d8c51be01220058540ee9dbe))
* **web:** hide the entries at once when locking ([#157](https://github.com/src-dbgr/hatchlock/issues/157)) ([31e3845](https://github.com/src-dbgr/hatchlock/commit/31e38458691223ab7281585e89805028ec3becf6))
* **web:** keep the saved key file when the form of a new vault comes back ([#156](https://github.com/src-dbgr/hatchlock/issues/156)) ([1eb0bcf](https://github.com/src-dbgr/hatchlock/commit/1eb0bcf53d6c53432e8b6e91299a902606e55c1e))


### Build and Dependencies

* **deps:** bump com.fasterxml.jackson.core:jackson-databind from 2.23.0 to 2.23.1 in the maven-minor-patch group ([#147](https://github.com/src-dbgr/hatchlock/issues/147)) ([c1c69e5](https://github.com/src-dbgr/hatchlock/commit/c1c69e5a5795b45a71f8d221ba2c5fbbf57ee3d5))

## [2.3.0](https://github.com/src-dbgr/hatchlock/compare/v2.2.0...v2.3.0) (2026-12-15)


### Features

* add fields, tags, favourite and expiry while creating an entry ([#81](https://github.com/src-dbgr/hatchlock/issues/81)) ([403602a](https://github.com/src-dbgr/hatchlock/commit/403602a081ec52fa8452e47c2629ac69a8dec451))
* app side of the browser bridge (socket, pairing, encrypted sessions, API) ([#93](https://github.com/src-dbgr/hatchlock/issues/93)) ([cb251c5](https://github.com/src-dbgr/hatchlock/commit/cb251c5f8d0449559a24ad67b805ac947fd9ae5b))
* **bridge:** choose a login in the app when nothing matches the page ([#108](https://github.com/src-dbgr/hatchlock/issues/108)) ([fc0af57](https://github.com/src-dbgr/hatchlock/commit/fc0af5721c79b0e66e89eb0d2ee73e3e33fac080))
* **bridge:** copy username, password and code for the extension, by the app ([#115](https://github.com/src-dbgr/hatchlock/issues/115)) ([2e8a679](https://github.com/src-dbgr/hatchlock/commit/2e8a679204634adecb90d9739a61c336614d035f))
* **bridge:** fill cards and identities into payment and address forms ([#121](https://github.com/src-dbgr/hatchlock/issues/121)) ([66c9aab](https://github.com/src-dbgr/hatchlock/commit/66c9aabd7fcde03666e2f53313dfdf0d7f0e7b0b))
* **bridge:** save logins and generate passwords from the browser extension ([#106](https://github.com/src-dbgr/hatchlock/issues/106)) ([658d0c5](https://github.com/src-dbgr/hatchlock/commit/658d0c571a76309db0d42da50ba630dba7842852))
* **bridge:** show each candidate's password health in the extension ([#118](https://github.com/src-dbgr/hatchlock/issues/118)) ([ee5e887](https://github.com/src-dbgr/hatchlock/commit/ee5e8874571dac4c39bdb9c977417194f449cb60))
* enter several websites when creating a login ([#85](https://github.com/src-dbgr/hatchlock/issues/85)) ([06a1604](https://github.com/src-dbgr/hatchlock/commit/06a16047a0e37246bdbaa2c3210e754ccf3ddc8b))
* **export:** carry attachments in the encrypted complete export and import them back ([#119](https://github.com/src-dbgr/hatchlock/issues/119)) ([bbf3be8](https://github.com/src-dbgr/hatchlock/commit/bbf3be8b8369783adbde095f00d802cfb1bcf8e2))
* **export:** export selected entries, encrypted, to share them ([#111](https://github.com/src-dbgr/hatchlock/issues/111)) ([fda37bd](https://github.com/src-dbgr/hatchlock/commit/fda37bd6e4fb8cd54ff2ef6d8fab2224bc106f3e))
* **import:** read 1Password 1PUX exports with their attachments ([#107](https://github.com/src-dbgr/hatchlock/issues/107)) ([9f2f01e](https://github.com/src-dbgr/hatchlock/commit/9f2f01e082b47773b4694a69d817c417c69e2a2f))
* **import:** read Proton Pass exports, plain ZIP and PGP-encrypted ([#105](https://github.com/src-dbgr/hatchlock/issues/105)) ([1ecc188](https://github.com/src-dbgr/hatchlock/commit/1ecc188f1b53390d6ec87f7bc181d94013fb699d))
* list possible duplicate entries in the password report ([#86](https://github.com/src-dbgr/hatchlock/issues/86)) ([86dbb20](https://github.com/src-dbgr/hatchlock/commit/86dbb20a447562d4afcb653a9cba12e007f0e883))
* **list:** sort entries by name, creation or last change ([#114](https://github.com/src-dbgr/hatchlock/issues/114)) ([e514351](https://github.com/src-dbgr/hatchlock/commit/e5143518e0519ed152e879eaea4a9d767a1cc10a))
* match page origins to vault logins for the browser bridge ([#91](https://github.com/src-dbgr/hatchlock/issues/91)) ([3cf702e](https://github.com/src-dbgr/hatchlock/commit/3cf702e36a67cd6a41c27a099372bdc316331491))
* name the saved site a page imitates in the bridge's candidates answer ([#99](https://github.com/src-dbgr/hatchlock/issues/99)) ([71a892e](https://github.com/src-dbgr/hatchlock/commit/71a892ea65d4f7873ef7ac7350af0e61c0f7d7dd))
* recognise CSV exports of Apple Passwords, Safari and Proton Pass ([#76](https://github.com/src-dbgr/hatchlock/issues/76)) ([1816fba](https://github.com/src-dbgr/hatchlock/commit/1816fba067b28500d2f02ccd9ea34d596d71edfe))
* **recovery:** add k-of-n recovery share construction and vectors ([#135](https://github.com/src-dbgr/hatchlock/issues/135)) ([276a169](https://github.com/src-dbgr/hatchlock/commit/276a1693b937f4bafbd4def28a89e37d7c55c541))
* register the development build of the browser extension with hatch browser setup --dev ([#95](https://github.com/src-dbgr/hatchlock/issues/95)) ([2fb5794](https://github.com/src-dbgr/hatchlock/commit/2fb5794db02baf0cee9090f02d3855b06aa3f23c))
* **rekey:** re-key the vault with a guided password rotation ([#122](https://github.com/src-dbgr/hatchlock/issues/122)) ([eb5c54d](https://github.com/src-dbgr/hatchlock/commit/eb5c54d605e9612a5c6a256a43f1f184cb9cd06e))
* relay hatchlock-bridge and browser host registration ([#94](https://github.com/src-dbgr/hatchlock/issues/94)) ([179a08f](https://github.com/src-dbgr/hatchlock/commit/179a08f99def6c0afa7a2ac6cb96a2f4a1d927df))
* send a code with every message the server shows, and translate it in the web app ([#104](https://github.com/src-dbgr/hatchlock/issues/104)) ([504bcf6](https://github.com/src-dbgr/hatchlock/commit/504bcf64c0dc95de779336f30f62c42422f0a43e))
* show in the import preview what is not taken over ([#87](https://github.com/src-dbgr/hatchlock/issues/87)) ([427d95b](https://github.com/src-dbgr/hatchlock/commit/427d95b4c2a08eaf57e8effefb30a5d5b6c07840))
* **slots:** list and remove device slots ([#136](https://github.com/src-dbgr/hatchlock/issues/136)) ([bfcb36d](https://github.com/src-dbgr/hatchlock/commit/bfcb36dee2cd008fd75d825c561973f634beb225))
* **sync:** add merge specification, reference merge and vectors ([#138](https://github.com/src-dbgr/hatchlock/issues/138)) ([b8e680b](https://github.com/src-dbgr/hatchlock/commit/b8e680b9c542fff95cc9b40631ddfc1bf810c007))
* take over one-time codes when importing a CSV ([#79](https://github.com/src-dbgr/hatchlock/issues/79)) ([8dc80c6](https://github.com/src-dbgr/hatchlock/commit/8dc80c64cbaab25df560c00be42c3f05f2d52e82))
* **web:** meet WCAG 2.2 AA and check it in the tests ([#102](https://github.com/src-dbgr/hatchlock/issues/102)) ([6f46366](https://github.com/src-dbgr/hatchlock/commit/6f463669e0e9a88496ac1fc4357a49d1b3f89dab))
* **web:** translate browser setup status messages ([#123](https://github.com/src-dbgr/hatchlock/issues/123)) ([c8d9241](https://github.com/src-dbgr/hatchlock/commit/c8d9241999668e08f00bfc59ed29fd9e42fbd91f))
* **web:** translate the web UI, with German as the first further language ([#97](https://github.com/src-dbgr/hatchlock/issues/97)) ([361898c](https://github.com/src-dbgr/hatchlock/commit/361898c6f45b595ca2ccc067c6c9192acc0f3ff1))


### Bug Fixes

* **bridge:** hold the pairing code as a char array and wipe it ([#109](https://github.com/src-dbgr/hatchlock/issues/109)) ([a0ea999](https://github.com/src-dbgr/hatchlock/commit/a0ea99955e8e67689616b86fd374eb1cdf888ddb))
* **export:** never export values of field kinds from newer versions ([#133](https://github.com/src-dbgr/hatchlock/issues/133)) ([0b94ad6](https://github.com/src-dbgr/hatchlock/commit/0b94ad6537eaa1cbf7b6ae10bc0df282d0c426b4))
* give the select fields' arrow room from the edge ([#77](https://github.com/src-dbgr/hatchlock/issues/77)) ([84a9bc9](https://github.com/src-dbgr/hatchlock/commit/84a9bc939bf40af5abccdd9c3b1a7e6d82d9cb29))
* **packaging:** build only the app image locally, installers only in CI ([#117](https://github.com/src-dbgr/hatchlock/issues/117)) ([2e515b8](https://github.com/src-dbgr/hatchlock/commit/2e515b86f52af8b0ff0e44436ed15a6d43e3de9d))
* read the custom fields of a CSV row without turning them into a String ([#88](https://github.com/src-dbgr/hatchlock/issues/88)) ([cc8c98f](https://github.com/src-dbgr/hatchlock/commit/cc8c98f2006ce251378381e4bea4e84d1325fba7))
* say that development registrations work while the extension is unpublished ([#96](https://github.com/src-dbgr/hatchlock/issues/96)) ([44a1924](https://github.com/src-dbgr/hatchlock/commit/44a1924c2a481cf7ea459921f824332730158333))


### Security

* **jvm:** ignore Java option variables and verify the effective hardening ([#140](https://github.com/src-dbgr/hatchlock/issues/140)) ([53da134](https://github.com/src-dbgr/hatchlock/commit/53da134c30df0b743720f4bbbabb932c346267e9))
* **memory:** keep keys out of core dumps ([#128](https://github.com/src-dbgr/hatchlock/issues/128)) ([fe2707a](https://github.com/src-dbgr/hatchlock/commit/fe2707a6817c78f8c37c6fe1bfdb5c81a6a453da))
* **web:** refuse web mode on Windows without exclusive port binding ([#134](https://github.com/src-dbgr/hatchlock/issues/134)) ([c239506](https://github.com/src-dbgr/hatchlock/commit/c239506f14420df2e54a506a8a2d21c35107151f))


### Performance

* **bridge:** serve every instance from one relay per browser profile ([#103](https://github.com/src-dbgr/hatchlock/issues/103)) ([8a9e3b5](https://github.com/src-dbgr/hatchlock/commit/8a9e3b5f3d2d7a3a3d01859eaeb15d50c163fac2))


### Documentation

* concept for the browser extension ([#89](https://github.com/src-dbgr/hatchlock/issues/89)) ([5943ee5](https://github.com/src-dbgr/hatchlock/commit/5943ee51f5609658eda983c783e76a523c69db0a))
* **concepts:** add folder sync concept with conflict merge ([#130](https://github.com/src-dbgr/hatchlock/issues/130)) ([505a73e](https://github.com/src-dbgr/hatchlock/commit/505a73e655b7784c9d283bb5e9254f7081bc4618))
* **concepts:** add k-of-n recovery shares concept ([#131](https://github.com/src-dbgr/hatchlock/issues/131)) ([dc8b775](https://github.com/src-dbgr/hatchlock/commit/dc8b775ccb4cbdcb514d2e100a9d9355ac32ca71))
* **concepts:** add passkey provider concept ([#132](https://github.com/src-dbgr/hatchlock/issues/132)) ([fe7c862](https://github.com/src-dbgr/hatchlock/commit/fe7c862033394178aa029c8d67001ba643e551ca))
* **concepts:** add secure enclave device slot concept ([#129](https://github.com/src-dbgr/hatchlock/issues/129)) ([2a84509](https://github.com/src-dbgr/hatchlock/commit/2a84509e093ef7579c6223c2eb5c568e3f3277aa))
* decide how to import KeePass KDBX 4 files ([#110](https://github.com/src-dbgr/hatchlock/issues/110)) ([743d8b2](https://github.com/src-dbgr/hatchlock/commit/743d8b2205672a385eff8e545ac3993dd352666b))
* describe only the current version in the user documentation ([#82](https://github.com/src-dbgr/hatchlock/issues/82)) ([0463ff0](https://github.com/src-dbgr/hatchlock/commit/0463ff0a4955d2a4a21f59f704bed48786054685))
* describe the inline menu as built in the browser extension concept ([#101](https://github.com/src-dbgr/hatchlock/issues/101)) ([dd2cd4a](https://github.com/src-dbgr/hatchlock/commit/dd2cd4a0811b74e1f63d3ae2fe3c264e971a214e))
* record the decisions on the browser extension concept ([#90](https://github.com/src-dbgr/hatchlock/issues/90)) ([b79797e](https://github.com/src-dbgr/hatchlock/commit/b79797e1ed93b66a3227b680970d46e29f479bca))
* slim the README down and move the details to docs/ ([#80](https://github.com/src-dbgr/hatchlock/issues/80)) ([87bdfb5](https://github.com/src-dbgr/hatchlock/commit/87bdfb50a99a01c0e9e24fe6972007c7d09baa2b))


### Build and Dependencies

* **deps:** bump the maven-minor-patch group with 3 updates ([#126](https://github.com/src-dbgr/hatchlock/issues/126)) ([791d4f6](https://github.com/src-dbgr/hatchlock/commit/791d4f6eeb9156c37e668a545b1088a3ffe8abe6))
* refresh the Public Suffix List ([#143](https://github.com/src-dbgr/hatchlock/issues/143)) ([39e94fe](https://github.com/src-dbgr/hatchlock/commit/39e94fe303d81dd9b447e0f36160d69cad92a875))

## [2.2.0](https://github.com/src-dbgr/hatchlock/compare/v2.1.0...v2.2.0) (2026-12-08)


### Features

* find leaked passwords in a downloaded Pwned Passwords file ([#72](https://github.com/src-dbgr/hatchlock/issues/72)) ([db2e573](https://github.com/src-dbgr/hatchlock/commit/db2e5730ea1b6aab44a0b8d619d83b5a8fc22e8b))
* password report for weak and reused passwords ([#71](https://github.com/src-dbgr/hatchlock/issues/71)) ([f9f6db8](https://github.com/src-dbgr/hatchlock/commit/f9f6db83bf049f64de5f86d96e03221cf960c23a))
* record when a password was set and list year-old passwords ([#73](https://github.com/src-dbgr/hatchlock/issues/73)) ([155de3e](https://github.com/src-dbgr/hatchlock/commit/155de3ed4c6a10b2a8cebc8724186adc3bc8e792))
* rename a tag on every entry in the web app ([#70](https://github.com/src-dbgr/hatchlock/issues/70)) ([2879956](https://github.com/src-dbgr/hatchlock/commit/2879956aa2e2129e76771408fcf0ecedc21ab0f3))
* tags, favourites and expiry dates on the command line ([#68](https://github.com/src-dbgr/hatchlock/issues/68)) ([0a25395](https://github.com/src-dbgr/hatchlock/commit/0a253953dcd040f42ffebe4b0cedab79301204f5))


### Bug Fixes

* keep a vault locked when a sync client deletes its lock file ([#74](https://github.com/src-dbgr/hatchlock/issues/74)) ([1424178](https://github.com/src-dbgr/hatchlock/commit/142417879e5cd710391d93cd4e921a3e3c76d9b9))

## [2.1.0](https://github.com/src-dbgr/hatchlock/compare/v2.0.1...v2.1.0) (2026-12-08)


### Features

* import bitwarden json and export everything as complete json ([#62](https://github.com/src-dbgr/hatchlock/issues/62)) ([b84e92b](https://github.com/src-dbgr/hatchlock/commit/b84e92b85842d04e4e6facf7db609b4a21ed6a78))
* vault format 7 with entry kinds (notes, cards, identities), custom fields, one-time codes, tags, trash and attachments; the first unlock updates the vault and keeps a verified copy of the previous file, and Hatchlock 2.0 and older cannot open an updated vault, so update every computer that shares it ([#61](https://github.com/src-dbgr/hatchlock/issues/61)) ([ba6be3b](https://github.com/src-dbgr/hatchlock/commit/ba6be3b4159c80f7153b7a751da2e2529660df01))


### Bug Fixes

* answer an import file a little over 16 MiB with 413 instead of a reset ([#66](https://github.com/src-dbgr/hatchlock/issues/66)) ([67eabc7](https://github.com/src-dbgr/hatchlock/commit/67eabc71c4317e8b0ab162efd4429e27ee5937af))


### Documentation

* add concept for entry model 2 (vault format 7) ([#50](https://github.com/src-dbgr/hatchlock/issues/50)) ([80046ee](https://github.com/src-dbgr/hatchlock/commit/80046ee4ffd137dcb1bdb7eecc4342d02ded72e6))

## [2.0.1](https://github.com/src-dbgr/hatchlock/compare/v2.0.0...v2.0.1) (2026-12-06)


### Bug Fixes

* recommend writing the recovery code by hand and explain the risks of printing ([ba6351a](https://github.com/src-dbgr/hatchlock/commit/ba6351a4d8ed907252468f4111978635459b7d88))
* say that the recovery code is set up, and that Hatchlock keeps no copy of it ([ba6351a](https://github.com/src-dbgr/hatchlock/commit/ba6351a4d8ed907252468f4111978635459b7d88))

## [2.0.0](https://github.com/src-dbgr/hatchlock/compare/v1.5.0...v2.0.0) (2026-12-06)


### ⚠ BREAKING CHANGES

* The first unlock with 2.0 (in the app, or `hatch` in a terminal) updates a vault to format 6, after saving and checking a copy in `backups/`; no password changes. Versions 1.x cannot open an updated vault, so update Hatchlock on every computer that uses it (1.5 shows that a newer version is needed; 1.0 to 1.4 do not start on it). Every vault now has a recovery code: write it down in the one-time step after the update; *Forgot your master passphrase?* and `hatch recover` use it. Scripts without a terminal can read but not write a vault until it was opened once in the app or in a terminal, and stop with exit code 5 if the vault has no recovery code 14 days after the update. The key-file endpoints are replaced by `PUT /api/vault/master`.

### Features

* store vaults in format 6 with key slots and a mandatory recovery code ([e892e0c](https://github.com/src-dbgr/hatchlock/commit/e892e0c3ac1f45c993847008ee94a756f9b8dcf8))

## [1.5.0](https://github.com/src-dbgr/hatchlock/compare/v1.4.0...v1.5.0) (2026-12-06)


### Features

* prepare for the next vault format (compatibility release) ([#42](https://github.com/src-dbgr/hatchlock/issues/42)) ([5dc95d3](https://github.com/src-dbgr/hatchlock/commit/5dc95d3c419c437b5b6f8ce2b99f3fb725e9786f))


### Documentation

* explain installing and updating the unsigned builds ([#40](https://github.com/src-dbgr/hatchlock/issues/40)) ([d50a614](https://github.com/src-dbgr/hatchlock/commit/d50a614c9abc8dbc66f2941d9edc2e2df3aa4768))

## [1.4.0](https://github.com/src-dbgr/hatchlock/compare/v1.3.2...v1.4.0) (2026-12-06)


### Features

* show the lock open while the vault is unlocked ([#37](https://github.com/src-dbgr/hatchlock/issues/37)) ([b13aad3](https://github.com/src-dbgr/hatchlock/commit/b13aad382ca53e01fecce1948607ff460bd627e1))


### Documentation

* concept for key slots, passkey unlock, recovery and re-keying ([#36](https://github.com/src-dbgr/hatchlock/issues/36)) ([991c2d1](https://github.com/src-dbgr/hatchlock/commit/991c2d154443494364e634fe8ef92af038ab28fd))

## [1.3.2](https://github.com/src-dbgr/hatchlock/compare/v1.3.1...v1.3.2) (2026-12-06)


### Bug Fixes

* keep the session token out of the vault folder, so a synced folder no longer uploads it ([5b222cd](https://github.com/src-dbgr/hatchlock/commit/5b222cd6ea966e9df5a5ceca8697dd391ba901e8))
* lock the vault after waking from sleep and after 5 minutes without activity ([5b222cd](https://github.com/src-dbgr/hatchlock/commit/5b222cd6ea966e9df5a5ceca8697dd391ba901e8))

## [1.3.1](https://github.com/src-dbgr/hatchlock/compare/v1.3.0...v1.3.1) (2026-12-06)


### Bug Fixes

* wrap the plain-text export warning as one paragraph ([#32](https://github.com/src-dbgr/hatchlock/issues/32)) ([80398e0](https://github.com/src-dbgr/hatchlock/commit/80398e047d032dc7b34f58266ba7589f9db23f44))

## [1.3.0](https://github.com/src-dbgr/hatchlock/compare/v1.2.1...v1.3.0) (2026-12-05)


### Features

* encrypted export in the open age format and unencrypted CSV export, in the web app and with `hatch export` ([f72599f](https://github.com/src-dbgr/hatchlock/commit/f72599fe1ab04b256d6405eed68b37887e59055c))
* import encrypted exports (.age) with preview and duplicate detection; generated entries are restored as generated in the same vault ([f72599f](https://github.com/src-dbgr/hatchlock/commit/f72599fe1ab04b256d6405eed68b37887e59055c))
* new egg-shaped padlock logo and a teal colour throughout the app ([f72599f](https://github.com/src-dbgr/hatchlock/commit/f72599fe1ab04b256d6405eed68b37887e59055c))
* the strength meter rates passphrases for an offline attack on a stolen file and shows only the verdict ([f72599f](https://github.com/src-dbgr/hatchlock/commit/f72599fe1ab04b256d6405eed68b37887e59055c))


### Bug Fixes

* Argon2id and scrypt share one memory pool, so exporting does not use up the app's memory ([f72599f](https://github.com/src-dbgr/hatchlock/commit/f72599fe1ab04b256d6405eed68b37887e59055c))

## [1.2.1](https://github.com/src-dbgr/hatchlock/compare/v1.2.0...v1.2.1) (2026-12-05)


### Bug Fixes

* the change-master form points out an unchanged master passphrase while typing and disables the button ([d9afd38](https://github.com/src-dbgr/hatchlock/commit/d9afd38c7691b728d9182e5866a2d79902cc1315))
* the macOS app's bundled runtime license files are writable, so removing the quarantine with xattr prints no errors ([d9afd38](https://github.com/src-dbgr/hatchlock/commit/d9afd38c7691b728d9182e5866a2d79902cc1315))

## [1.2.0](https://github.com/src-dbgr/hatchlock/compare/v1.1.0...v1.2.0) (2026-12-05)


### Features

* refuse a new master passphrase that is the same as the current one, in the browser, the API and `hatch master` ([c3857a2](https://github.com/src-dbgr/hatchlock/commit/c3857a284ace9e0a1aee9b1128c419ca4c9e68b8))
* show the app version with links to its release notes and to the latest release, in every footer and in the Security dialog ([c3857a2](https://github.com/src-dbgr/hatchlock/commit/c3857a284ace9e0a1aee9b1128c419ca4c9e68b8))

## [1.1.0](https://github.com/src-dbgr/hatchlock/compare/v1.0.3...v1.1.0) (2026-12-05)


### Features

* strength meter for a new master passphrase that refuses weak ones (zxcvbn, offline in the browser) ([61a1c1e](https://github.com/src-dbgr/hatchlock/commit/61a1c1ecbf1f48118a2f5a654bc222f3b810416a))
* suggest a master passphrase of random words from the EFF Large Wordlist, in the web app and with `hatch passphrase` ([61a1c1e](https://github.com/src-dbgr/hatchlock/commit/61a1c1ecbf1f48118a2f5a654bc222f3b810416a))


### Build and Dependencies

* ship NOTICE, LICENSE and the third-party licence texts in the jar and in every app package ([61a1c1e](https://github.com/src-dbgr/hatchlock/commit/61a1c1ecbf1f48118a2f5a654bc222f3b810416a))

## [1.0.3](https://github.com/src-dbgr/hatchlock/compare/v1.0.2...v1.0.3) (2026-12-05)


### Security

* nonces for handing over to a running app come from the NIST SP 800-90A DRBG like every other random value ([5bcee1f](https://github.com/src-dbgr/hatchlock/commit/5bcee1fb46fe1ed219ef3f893d3c5466d2b94028))


### Documentation

* dated cryptography section in SECURITY.md with the complete list of algorithms, the post-quantum assessment and the basis of the review ([5bcee1f](https://github.com/src-dbgr/hatchlock/commit/5bcee1fb46fe1ed219ef3f893d3c5466d2b94028))

## [1.0.2](https://github.com/src-dbgr/hatchlock/compare/v1.0.1...v1.0.2) (2026-12-05)


### Bug Fixes

* mark the server as shutting down before it locks the vault on memory pressure ([#20](https://github.com/src-dbgr/hatchlock/issues/20)) ([5b0921d](https://github.com/src-dbgr/hatchlock/commit/5b0921d7d397bb3e3ed13713bd48b0d258aeb085))

## [1.0.1](https://github.com/src-dbgr/hatchlock/compare/v1.0.0...v1.0.1) (2026-12-05)


### Documentation

* post-quantum status in README and SECURITY.md ([#17](https://github.com/src-dbgr/hatchlock/issues/17)) ([7e79cba](https://github.com/src-dbgr/hatchlock/commit/7e79cbaf08cf2e151bcc88058b9ab793faddeb44))

## [1.0.0](https://github.com/src-dbgr/hatchlock/compare/v1.0.0-rc3...v1.0.0) (2026-12-01)


### Features

* encrypted local vault with a random data key, protected by the master passphrase (Argon2id) and an optional key file; older vaults are re-keyed once on unlock ([95aee78](https://github.com/src-dbgr/hatchlock/commit/95aee78d5c329143b33f3e4e25c3e43ed5632f9f))
* generated passwords are derived on demand from the vault key and a per-entry token and are never stored ([95aee78](https://github.com/src-dbgr/hatchlock/commit/95aee78d5c329143b33f3e4e25c3e43ed5632f9f))
* import from Bitwarden, 1Password, Chrome/Edge/Brave, Firefox and generic CSV files with duplicate detection, all in one transaction; export to CSV ([95aee78](https://github.com/src-dbgr/hatchlock/commit/95aee78d5c329143b33f3e4e25c3e43ed5632f9f))
* local web app, reachable only from this computer, and the `hatch` command line, including `hatch get --copy` with automatic clipboard clearing ([95aee78](https://github.com/src-dbgr/hatchlock/commit/95aee78d5c329143b33f3e4e25c3e43ed5632f9f))
* native installers with their own Java runtime for macOS (Apple Silicon), Windows and Linux, with SHA-256 checksums and signed build provenance ([95aee78](https://github.com/src-dbgr/hatchlock/commit/95aee78d5c329143b33f3e4e25c3e43ed5632f9f))
* renamed to Hatchlock; vaults in `~/.seed-perm-pw-mgr`, `spm1:` tokens and `spmk1:` key files keep working ([95aee78](https://github.com/src-dbgr/hatchlock/commit/95aee78d5c329143b33f3e4e25c3e43ed5632f9f))
* saved passwords for existing logins, with a history of up to five previous passwords for every entry ([95aee78](https://github.com/src-dbgr/hatchlock/commit/95aee78d5c329143b33f3e4e25c3e43ed5632f9f))
* several vaults, master passphrase change and key file on or off, none of which changes a password ([95aee78](https://github.com/src-dbgr/hatchlock/commit/95aee78d5c329143b33f3e4e25c3e43ed5632f9f))


### Security

* memory-hardened JVM, a per-run session token, rate limits and a clean lock-and-stop when memory runs short ([95aee78](https://github.com/src-dbgr/hatchlock/commit/95aee78d5c329143b33f3e4e25c3e43ed5632f9f))


### Documentation

* contributing guide and security policy with private vulnerability reporting ([95aee78](https://github.com/src-dbgr/hatchlock/commit/95aee78d5c329143b33f3e4e25c3e43ed5632f9f))

## [1.0.0-rc3] - 2026-12-01

First release candidate of Hatchlock (formerly Seed Perm) with native
installers. Please report problems with the packages before 1.0.0.

### Added
- Encrypted vault with a random data key, protected by the master passphrase and
  an optional key file (Argon2id). Older vaults are re-keyed once on unlock.
- Generated passwords, derived from the vault key and a per-entry token, and
  saved passwords for existing logins, with a history of previous passwords.
- CSV import (Bitwarden, 1Password, Chrome/Edge/Brave, Firefox, generic CSV) with
  duplicate detection, in one transaction.
- Several vaults: create, switch, rename, back up, delete; change the master
  passphrase; turn the key file on or off.
- Local web app (only reachable from this computer) and the `hatch` command line,
  including `hatch get --copy` with automatic clipboard clearing.
- Native packages with their own Java runtime: macOS (.dmg), Windows (.msi, .zip),
  Linux (.deb, .tar.gz), plus the jar, SHA-256 checksums and build provenance
  attestations.

### Changed
- Renamed from Seed Perm to Hatchlock: the command line is now `hatch`, the
  packages are `hatchlock-…` with the app Hatchlock, and the default vault folder
  is `~/.hatchlock`. As long as there is no folder `~/.hatchlock`, the old folder
  `~/.seed-perm-pw-mgr` is still used as it is (nothing is moved; to switch, quit
  the app and rename it). Once both exist, `hatch vaults` points to the old one.
  `spm1:` tokens, `spmk1:` key files and existing vaults are unchanged.

### Known limitations
- The packages are not code-signed; macOS and Windows warn on the first start.
- A local program can flood the web app until it locks the vault and stops
  (no data loss); see DESIGN.md.
