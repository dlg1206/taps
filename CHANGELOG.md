# CHANGELOG


## v1.0.0 (2025-04-07)

### Bug Fixes

- Add cve and cwe data when updating
  ([`f289e98`](https://github.com/dlg1206/threat-actor-database/commit/f289e98eac9e9d2797fb1fc44aeda57c55dfd07e))

- Address db creation errors
  ([`3e8833c`](https://github.com/dlg1206/threat-actor-database/commit/3e8833c882323cc57f3d0d8c0c0738ac56792e7e))

- Await nvd update if used with load
  ([`ef7b1dc`](https://github.com/dlg1206/threat-actor-database/commit/ef7b1dcd311604300f8530a3638ccaea55961fde))

- Correct csv input order
  ([`f73fa3f`](https://github.com/dlg1206/threat-actor-database/commit/f73fa3f58eea14e92347bcd22cde1f1de19e7c62))

- Correct file names
  ([`1a4816c`](https://github.com/dlg1206/threat-actor-database/commit/1a4816cfc7877eb114c4e73057ccc857cd3dfc53))

- Correct table and key typo
  ([`6ba187f`](https://github.com/dlg1206/threat-actor-database/commit/6ba187fd76aa724857766db43acf435c851b474d))

- Correct technical impact key
  ([`660dbf4`](https://github.com/dlg1206/threat-actor-database/commit/660dbf4e0048919ccebe64c4f76566bc23f22cc0))

- Create directory path to new db file
  ([`93a1161`](https://github.com/dlg1206/threat-actor-database/commit/93a1161e5f07982fbd98a8348ecbc723b014de7b))

- Fix cwe text extraction
  ([`905c9b5`](https://github.com/dlg1206/threat-actor-database/commit/905c9b59cda7c04082c53e5e18816db3335cb69f))

- Handle when cwe from mitre dne
  ([`135353a`](https://github.com/dlg1206/threat-actor-database/commit/135353a2ecfd57680d058c54ddf3268b3b031907))

- Handler server if no args
  ([`58ed4ba`](https://github.com/dlg1206/threat-actor-database/commit/58ed4baaa22a659468c34727fb30c2fa35ef7e26))

- Remove dispatcher
  ([`f990a55`](https://github.com/dlg1206/threat-actor-database/commit/f990a55478663b44d356f8e8a0d2bf3d1116d910))

- Strip text when searching for cve and cwe data
  ([`4fb68a8`](https://github.com/dlg1206/threat-actor-database/commit/4fb68a8d9bd8cca14c7cc680639d0120efea8cd9))

- Strip whitespace before input
  ([`67d661c`](https://github.com/dlg1206/threat-actor-database/commit/67d661c17746af50ba2c6d17a397ded177ac4e7b))

- Use full cwe tag instead of just number
  ([`00fd287`](https://github.com/dlg1206/threat-actor-database/commit/00fd287aba446e950c434e75f806f52f07db57b5))

### Build System

- Add PyYAML lib
  ([`9cf826e`](https://github.com/dlg1206/threat-actor-database/commit/9cf826e061c96999d086078f6cf27285e7768701))

- Add requests lib
  ([`ebe8462`](https://github.com/dlg1206/threat-actor-database/commit/ebe8462732b7c3acf396a768b4ca0e890b6b8d34))

- Add requirements.txt
  ([`191296f`](https://github.com/dlg1206/threat-actor-database/commit/191296fe2e13ffac868f1bc2e737fb2488f155d5))

- Bump dependencies
  ([`63010c9`](https://github.com/dlg1206/threat-actor-database/commit/63010c9551c13e32efbd1356a4810ca7f4508be9))

- Remove development python dependencies
  ([`f5f6236`](https://github.com/dlg1206/threat-actor-database/commit/f5f623677d848d2adb459d56d96be0646d8fe8aa))

- Remove dotenv lib
  ([`93fbda8`](https://github.com/dlg1206/threat-actor-database/commit/93fbda85b69324666eeccf57ef9a33af923a7ef7))

- Update requirements.txt
  ([`25c6bb2`](https://github.com/dlg1206/threat-actor-database/commit/25c6bb29a21305d264f887823a01ed6e5bfe7633))

### Chores

- Add CVE and CWE data
  ([`1c6a9f3`](https://github.com/dlg1206/threat-actor-database/commit/1c6a9f37c2f6ba4dcde406c64b44d06c59029424))

- Add data
  ([`8760563`](https://github.com/dlg1206/threat-actor-database/commit/8760563baae5bb30f723954c307727855152e4c7))

- Add gitignore
  ([`ff10c20`](https://github.com/dlg1206/threat-actor-database/commit/ff10c208308e16e4ccc2c0f0d697dcdeb81f2653))

- Add updated sources
  ([`1ef1c23`](https://github.com/dlg1206/threat-actor-database/commit/1ef1c233aaca48d23b3e7d15eb36f3502b3e5020))

- Update gitignore with python
  ([`4950100`](https://github.com/dlg1206/threat-actor-database/commit/4950100b0e3f474c8e2d78d09c69b5807916ffda))

### Code Style

- Format readmes
  ([`c268208`](https://github.com/dlg1206/threat-actor-database/commit/c2682083897a3fe8bc35f0bd364addebd64f15e5))

- Lowercase db module
  ([`e997874`](https://github.com/dlg1206/threat-actor-database/commit/e997874e308e040684a3693fe0c85a46af5fc190))

- Remove redundant sql
  ([`aaa24b7`](https://github.com/dlg1206/threat-actor-database/commit/aaa24b7aedf34119433a1fdad6cbcc2daf15c1db))

- Restructure ddl directory
  ([`9c0e20b`](https://github.com/dlg1206/threat-actor-database/commit/9c0e20b9d69f26c1a7ffb61d57df86448fcac778))

- Standardize code layout
  ([`8ee28ce`](https://github.com/dlg1206/threat-actor-database/commit/8ee28ce4f8b319e8055bdb40c9eb58ed56ddf209))

- Standardize code layout
  ([`66454cb`](https://github.com/dlg1206/threat-actor-database/commit/66454cb1f8b966c23234520bae1bfc8318c75aa5))

### Documentation

- Add dev readme
  ([`6982da6`](https://github.com/dlg1206/threat-actor-database/commit/6982da6b4e683577b959c35a2bbde9e3b9ab2552))

- Add docstrings
  ([`bb04494`](https://github.com/dlg1206/threat-actor-database/commit/bb044948d058cd20029c8a602e92e08e66c2c257))

- Add generic insert/select docstrings
  ([`f47a10a`](https://github.com/dlg1206/threat-actor-database/commit/f47a10adaa7dd3447a56e4579cb9d0004259d0a1))

- Add log levels in python help menu
  ([`8b9ff3b`](https://github.com/dlg1206/threat-actor-database/commit/8b9ff3b7883ff3b5345f1fede296e2131f77e622))

- Add readme
  ([`ee18fed`](https://github.com/dlg1206/threat-actor-database/commit/ee18fed3099c0e257eb152be33013429b4532ee4))

- Create separate commands readme
  ([`57f3c0a`](https://github.com/dlg1206/threat-actor-database/commit/57f3c0a0bd70abe641b8f4a7574fa85529b1baa1))

- Update readme
  ([`6a961fa`](https://github.com/dlg1206/threat-actor-database/commit/6a961fa871eae9519563b7fa806f9cd893a8b0fe))

### Features

- Add additional threat tables to db
  ([`cc5dfb4`](https://github.com/dlg1206/threat-actor-database/commit/cc5dfb4219c19612c4257bab6cee75ab99432fc7))

- Add alias support
  ([`b7fd2ed`](https://github.com/dlg1206/threat-actor-database/commit/b7fd2ed5ab4553a3656b1f699867f64964703395))

- Add associate methods
  ([`b839c91`](https://github.com/dlg1206/threat-actor-database/commit/b839c91c608aef24f5a6f2e6ffab6d5be8ecda30))

- Add cli command to search NVD for cwes
  ([`4ed7bd9`](https://github.com/dlg1206/threat-actor-database/commit/4ed7bd93cf3da7e07a414d2d4893617a733fd9b1))

- Add cli command to upload threat actor data
  ([`0a31493`](https://github.com/dlg1206/threat-actor-database/commit/0a314932611560694de25be83afbcaec311b01c4))

- Add command to add technical impact data
  ([`0f57b5c`](https://github.com/dlg1206/threat-actor-database/commit/0f57b5c5bc1277ce4f4e9f64612a1c49a70bee67))

- Add cve and cwe tables
  ([`a6f8e93`](https://github.com/dlg1206/threat-actor-database/commit/a6f8e935a5f87a307c5024ef943f8d189109bd66))

- Add deployment dockerfile
  ([`5b2d77c`](https://github.com/dlg1206/threat-actor-database/commit/5b2d77cc4cb996459b94a1d63d222d41f90d046b))

- Add docker gui editor for db
  ([`0029f7d`](https://github.com/dlg1206/threat-actor-database/commit/0029f7d06a58586f856645d89fd452c44b9a1000))

- Add fatal log and exit
  ([`1117988`](https://github.com/dlg1206/threat-actor-database/commit/1117988bc7d606f564c606e1135e386a8decda15))

- Add flag to indicate if searched nvd or not
  ([`a571025`](https://github.com/dlg1206/threat-actor-database/commit/a571025d3cbf82e67466fec911cfc5dc1b71608e))

- Add force rebuild of db
  ([`9cc3442`](https://github.com/dlg1206/threat-actor-database/commit/9cc34422d4af55ec1a2b626a37361faf17395a33))

- Add generic insert/select
  ([`f791d1d`](https://github.com/dlg1206/threat-actor-database/commit/f791d1d761c36a6bf043d250e3c2026475322943))

- Add generic update
  ([`a21bda5`](https://github.com/dlg1206/threat-actor-database/commit/a21bda5b3c1da99c921899c6b689cbf1dd7a18a0))

- Add gt coding tables
  ([`b803a45`](https://github.com/dlg1206/threat-actor-database/commit/b803a45b6432710b89e44adb010d12634264cd82))

- Add init nvd code
  ([`a206b6f`](https://github.com/dlg1206/threat-actor-database/commit/a206b6f9daeca209222bf44842e01ba6d3058101))

- Add insert methods
  ([`c6bef6d`](https://github.com/dlg1206/threat-actor-database/commit/c6bef6ddf7695d13e687f7275fbff0e26d87b00a))

- Add load command to add associations
  ([`a086611`](https://github.com/dlg1206/threat-actor-database/commit/a08661190e46431d8bb01cc4bb92654dd0e1fc8b))

- Add loading bars to long-running operations
  ([`6fb9df6`](https://github.com/dlg1206/threat-actor-database/commit/6fb9df64d4b00a990ece690fc3379bdef186083f))

- Add logging level to cli args
  ([`2414f53`](https://github.com/dlg1206/threat-actor-database/commit/2414f53f733f2a0d380f6ef19a8a38d53729eb4e))

- Add logging messages
  ([`45be83d`](https://github.com/dlg1206/threat-actor-database/commit/45be83d7c583a3aa425cf3d7bd8e3198c261d09a))

- Add mitre pacakge to get cwe technical impact data
  ([`e280ef2`](https://github.com/dlg1206/threat-actor-database/commit/e280ef28e2e58f54e4bada70313d0b22b2d286a9))

Refs: #1

- Add module details to log message
  ([`f158133`](https://github.com/dlg1206/threat-actor-database/commit/f158133acee19da061c4392bdab6e383c6c7775c))

- Add public threat actor method
  ([`903584d`](https://github.com/dlg1206/threat-actor-database/commit/903584dd4b985767e9788728ade09d9744a975a6))

- Add script to create database
  ([`81860f5`](https://github.com/dlg1206/threat-actor-database/commit/81860f519374ff536b5d449a92d9fb16e0be6b43))

- Add simple cli for interacting with database
  ([`fe939da`](https://github.com/dlg1206/threat-actor-database/commit/fe939dab3dd466018ebaef1aa069698bdace0934))

- Add singleton logger
  ([`bf06497`](https://github.com/dlg1206/threat-actor-database/commit/bf06497b1a80bda1d2fae2b3712bc4af12bbe898))

- Add source to tag
  ([`0833367`](https://github.com/dlg1206/threat-actor-database/commit/0833367dda3509275eae9ad110d26c29ddcbc2bc))

- Add technical impact for cwes
  ([`f8f9045`](https://github.com/dlg1206/threat-actor-database/commit/f8f9045b2058bdba10fd06a6e8c056e834149b3d))

enforce foreign keys

- Add technical impact join table
  ([`daa83eb`](https://github.com/dlg1206/threat-actor-database/commit/daa83eba562e070c357b181c1b96ff68b9460421))

- Add technical impact when adding cwes
  ([`cbc2c92`](https://github.com/dlg1206/threat-actor-database/commit/cbc2c9230dc68edba0b25b574da12f1998a54531))

Refs: #1

- Add threat actor tables
  ([`a2036f5`](https://github.com/dlg1206/threat-actor-database/commit/a2036f5910f47cba9c3cd94be71e1c8aac622ee1))

- Add threat group and actor association
  ([`d00d023`](https://github.com/dlg1206/threat-actor-database/commit/d00d02353d42e23d9ef637646ae2f8a0c62d7a3c))

- Add top 10 kev
  ([`818a885`](https://github.com/dlg1206/threat-actor-database/commit/818a885e3b2017078ed42f530ac68b9d49bf8124))

- Add top 25 cwes
  ([`3e1009e`](https://github.com/dlg1206/threat-actor-database/commit/3e1009e9e81bb0a3cc5ab0d533e184ef3f045ea8))

- Add update command to search nvd to associate CWEs with CVEs
  ([`4359f39`](https://github.com/dlg1206/threat-actor-database/commit/4359f3961b28de57d4c7827e153716e6aa83db9d))

- Add updated db
  ([`6064484`](https://github.com/dlg1206/threat-actor-database/commit/6064484293dae5b76970d6a6c31de627e77a87bb))

- Add upsert methods
  ([`29fded1`](https://github.com/dlg1206/threat-actor-database/commit/29fded11be8acfa0b078014f6b424de5b0718150))

- Add X to Y association methods
  ([`3e3694a`](https://github.com/dlg1206/threat-actor-database/commit/3e3694aab101f38e79f04305e597a10a02168a30))

- Associate cwes to cves
  ([`fa2fbbd`](https://github.com/dlg1206/threat-actor-database/commit/fa2fbbdbb0de1751dafe9d41afb3d87f1b0512ae))

- Attach cve to threat actor
  ([`834c4bd`](https://github.com/dlg1206/threat-actor-database/commit/834c4bdf25fbe512a33f0731a39f4250ad12d577))

- Ensure data uploaded before associate
  ([`7bcfdfc`](https://github.com/dlg1206/threat-actor-database/commit/7bcfdfc799dc04a7644659e30b47e2371e044bea))

- Get all cves associated with a threat actor
  ([`fb897dd`](https://github.com/dlg1206/threat-actor-database/commit/fb897dd2b10306d608b2d3ac15898ef926631ff4))

- Insert new cve
  ([`98601eb`](https://github.com/dlg1206/threat-actor-database/commit/98601eb7c5e7cf657317f2712dba8c8031e820e9))

- Insert new cwe
  ([`78321be`](https://github.com/dlg1206/threat-actor-database/commit/78321be38fe01459e6da8c5c842ec425eb218a1b))

- Insert new threat actor
  ([`4ca07ea`](https://github.com/dlg1206/threat-actor-database/commit/4ca07ea0934a330a7671ca29a56a1e5b2dd92dfc))

- Mark optional fields as none
  ([`21e1091`](https://github.com/dlg1206/threat-actor-database/commit/21e10917cbbea70ece4fc1cf8af533ea3f5eba67))

- Recursive parse ddl directory
  ([`3e0e67f`](https://github.com/dlg1206/threat-actor-database/commit/3e0e67fc2a0fa93616c2df7fa1dc1979535e5cf2))

- Replace cli with GUI viewer
  ([`a9d7959`](https://github.com/dlg1206/threat-actor-database/commit/a9d79591d533efa53b150ac6d36a13c77d5d4c3b))

### Performance Improvements

- Only create database when dne
  ([`5aef046`](https://github.com/dlg1206/threat-actor-database/commit/5aef046595fb0ea4cae18a57e73c5abf3620dc4e))

### Refactoring

- Add upgraded database interface methods
  ([`94fc0c0`](https://github.com/dlg1206/threat-actor-database/commit/94fc0c0fd8fca95afb623be67b8415df79c27ecc))

- Change database name
  ([`43e9d65`](https://github.com/dlg1206/threat-actor-database/commit/43e9d653feb7db4d2daf6cda079e67cc781b1941))

- Change load from single file to bulk load
  ([`9eb1655`](https://github.com/dlg1206/threat-actor-database/commit/9eb1655951ae6c299e3f4c4c3bfedaefbc67f36b))

- Change order of load arguments
  ([`11dbc05`](https://github.com/dlg1206/threat-actor-database/commit/11dbc05c6500bc24de81147b58fc6d621d8f1a86))

- Create new database
  ([`2a62b4f`](https://github.com/dlg1206/threat-actor-database/commit/2a62b4ffee47aae7149296bc73e8a83587bb9340))

- Default value is empty string
  ([`e2b53ec`](https://github.com/dlg1206/threat-actor-database/commit/e2b53ec407145c2e6657a6e6f4e2127ab1320727))

- Don't lowercase input
  ([`2133956`](https://github.com/dlg1206/threat-actor-database/commit/213395682021b6ee633a2fecf7820535cf992591))

- Integrate nvd search
  ([`3a2dcac`](https://github.com/dlg1206/threat-actor-database/commit/3a2dcacb8eeb31a19e277001ea117c33b82a59b9))

- Make db ops private
  ([`223bec1`](https://github.com/dlg1206/threat-actor-database/commit/223bec1d57ef0f2dacdb6b65576ff2c66f1d8ca5))

- Make ranking primary key for kev table
  ([`e67f389`](https://github.com/dlg1206/threat-actor-database/commit/e67f389531691193d09745cc5b5afb21f3dd3773))

- Make ranking primary key for top cwe table
  ([`eae1e4c`](https://github.com/dlg1206/threat-actor-database/commit/eae1e4c7d2ba66caeac080f5ee6fe366c1bfa5ba))

- Make threat db implement generic sqlite db interface
  ([`7e116f6`](https://github.com/dlg1206/threat-actor-database/commit/7e116f6e757e0117622bc52971246e37b4a8a507))

- Move ddl to db package
  ([`3c8a598`](https://github.com/dlg1206/threat-actor-database/commit/3c8a598fc6c4c1bfd49e45ea6b3c18f20f8a6d49))

- Overhaul data db
  ([`e249b77`](https://github.com/dlg1206/threat-actor-database/commit/e249b77aefde25cb7030e4e30a474d4a8cb422cd))

- Remove data directories
  ([`8b51725`](https://github.com/dlg1206/threat-actor-database/commit/8b517251e36d0c6bf2885c2c2b51bdfe99a3f7d4))

- Remove dfault null for pk
  ([`f69f931`](https://github.com/dlg1206/threat-actor-database/commit/f69f931997a915cf4df3622ee468acb84117cd64))

- Remove IF NOT EXISTS constraint
  ([`f670491`](https://github.com/dlg1206/threat-actor-database/commit/f67049156254ecd515695ccaf5a35c60aa940adb))

- Remove not null constraint
  ([`b6657f0`](https://github.com/dlg1206/threat-actor-database/commit/b6657f0e0e8c8d9c0fbb305f5e7497956783a095))

- Remove not null requirement for join tables
  ([`c09be84`](https://github.com/dlg1206/threat-actor-database/commit/c09be84866f10397b7cfd084d3dca80b7fc75aba))

Done so drop down tables are available in sqlitebrowser tool

- Remove old get_associated methods
  ([`c622b27`](https://github.com/dlg1206/threat-actor-database/commit/c622b27e9bc345955c4125db318a9097c0b495b5))

- Remove unique cwe contraint
  ([`42dafc0`](https://github.com/dlg1206/threat-actor-database/commit/42dafc00c8346db4ed10e17de469c8f12ebebf7e))

- Remove unused technical impact column
  ([`f2da721`](https://github.com/dlg1206/threat-actor-database/commit/f2da721c4cd136b7f47cf63ef3552d52a16945a7))

- Remove unused upserts
  ([`2fba927`](https://github.com/dlg1206/threat-actor-database/commit/2fba92708e614e167b50f538927cb6edde4c7b5f))

- Remove writing to file
  ([`41a7822`](https://github.com/dlg1206/threat-actor-database/commit/41a7822bee9e81dbbc8b67fbdfcf1e7383336813))

- Require db file to operate
  ([`fd90cad`](https://github.com/dlg1206/threat-actor-database/commit/fd90cad5d55e4118d4829a0c07f91671ff0b5b49))

- Restructure associate
  ([`6a38c9f`](https://github.com/dlg1206/threat-actor-database/commit/6a38c9f62ca50b7db1a15e01753f2e2d69b2e7c3))

- Restructure cwe search
  ([`2ee38d8`](https://github.com/dlg1206/threat-actor-database/commit/2ee38d86c13625640d41ff8cefd74e9174be4256))

- Restructure database
  ([`d755aeb`](https://github.com/dlg1206/threat-actor-database/commit/d755aebf492fc037da8eaa5a0415e7e2cc5b068f))

- Restructure nvd search
  ([`d1a188b`](https://github.com/dlg1206/threat-actor-database/commit/d1a188b387357fecda57701ab152e331cf8107cd))

- Separate associate logic
  ([`31d4f3f`](https://github.com/dlg1206/threat-actor-database/commit/31d4f3f196ed4d1bfee68de90f731a57368e3603))

- Use only on source
  ([`1a43176`](https://github.com/dlg1206/threat-actor-database/commit/1a431763124740db631c4b35a6313094834ef137))

- Use tag id instead of name
  ([`48cbc98`](https://github.com/dlg1206/threat-actor-database/commit/48cbc982f11aeae7353c5a7e64c02e257685ce02))

- Wrap mitre request in try catch
  ([`3a0ddc1`](https://github.com/dlg1206/threat-actor-database/commit/3a0ddc155082d410b32b9318a206b69672fffcd3))
