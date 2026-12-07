# STATE — Switch 2 escalada (actualizado tras cada iteración)

## SecurityOrigin flip — **VERIFICADO** (2026-12-06 23:49Z, `so6-*`)

- Hay **dos** `SecurityOrigin` distintos:
  - copia de `StorageArea` (`localStorage`→`Storage`→`StorageArea`→q2), rc=1;
  - **el del Document**: `Document+0xC0 → SecurityOriginPolicy* → +8 → SecurityOrigin`, rc=4/6.
  Este último es el que usa `CachedResourceLoader::canRequest → m_document->securityOrigin().canDisplay()`.
- Flip aplicado en el origin del Document: word `+0x30` `0x00000000 → 0x01000100`
  (`+0x31` bit8 `m_universalAccess`, `+0x33` bit24 `m_canLoadLocalResources`);
  `so6-flip uni:1 local:1`.
- **Evidencia funcional (mismo URL, mismo run)**:
  - `pre-file`  `file:///` → `st:-1, thr:1, NetworkError code:19` (bloqueado);
  - `post-file` `file:///` → **`st:0, thr:0`** (sin excepción; pasa el control de seguridad).
  Igual para `file:///ns2probe.txt` y `file:///rom:/`.
- Pendiente: la capa WKC devuelve `len:0` (el `file://` ya no está bloqueado,
  pero hace falta una **ruta real** que exista para leer contenido).
- Offset determinista: `Document+0xC0` (probado en 2 boots). El Document está en
  `addrof(document)+0x18`.
- Sondeo: `secorigin_flip.js` (servido como `/sess_impl.js`); leer usa `qr`
  (CSSOM), escribir usa ARW `write32`. `slot.js` v225 expone `qr`/`read32`/`write32`.

## Estado real (medido, con logs en beacons.jsonl)

- **Consola**: Switch 2, firmware **23.5.0** (UA `NF/7.0.3.12.18`, `NintendoBrowser/5.2.0.56238`).
- **Entrada**: applet `WifiWebAuthApplet` (portal cautivo) servido por el PC (HTTP :80 / DNS :53).
- **kaiHEN**: NO corre nativo. Solo su NSO interpretado en OUNCE-EMU (`exit 0`, 3216 pasos).
- **Sin** modchip, **sin** entrada nativa, **sin** dump de keys de Switch 2.

## Primitivas disponibles (WebProcess)

- ARW dual typed-array (16 MB), `addrof`, JSC R/W (verificado `arw-COMPLETE`, `jv-prop-write`).
- P9: redirección PAC-legal de host function JS (ABI JS) — `p9s-result hijacked=42.5`.
- Lectura segura `qr`, escaneo de heap/relocaciones, `svcWalk` (grafo XHR).
- Fuzzer de parsers WebKit (`fuzz.js` v2, seeds dirigidos por servidor).

## Mapa de servicios del applet (medido, v207/v208)

- **Alcanzables (por nombre)**: `ssl`, `bsd`, `nifm`, `nsd`.
- **NO presentes**: `fsp-srv`, `fsp-ldr`, `nvdrv:a`, `banana`, `ro:`, `ldr:ro`.
- **Objetos del grafo XHR (v177/v214/v218)**: `q0` = vtable firmado del `XMLHttpRequest`
  nativo (low16 `0x8a10`), `q1` = puntero a estructura hija del XHR, `+0x38` = bitfield
  `m_readyState` (bits 9-11) + `m_uploadComplete` (bit 6). **No son sesiones CMIF**.
- **Sesiones CMIF**: no localizadas. `svcWalk` solo alcanzó el grafo del XHR; la prueba de
  vida v216 (`0xDEAD` en `+0x38`) no afectó al envío. La enumeración por `sm:` exige una
  llamada cruda que P9 no da (ABI C++). Ruta cerrada.
- **ABI JSC (v211, fuente)**: `m_function` = `(JSGlobalObject*, CallFrame*)`; `x0` NO
  lleva el argumento (va en el CallFrame). La vía "double denormal en x0" queda refutada.
- Cliente FS global = 0. Estructuras `.data` de Arel = plantillas estáticas / HTTP/2.
- **JIT/WASM**: **REFUTADO en fuente**. `FeatureDefinesWKC.h` fija `ENABLE_JIT 0`,
  `ENABLE_DFG_JIT 0`, `ENABLE_FTL_JIT 0`, `ENABLE_C_LOOP 1`, `ENABLE_WEBASSEMBLY 0`.
  El applet es LLInt puro: no hay código generado que secuestrar. La única ejecución
  nativa posible es llamar a funciones nativas ya existentes (llamada virtual controlada).

## Material disponible

- Fuente del navegador: `NS2_23.5.0/{webkit_3.12.18, WKC_3.12.18}` (+ diff 0.12.5).
  Hallazgo: `TextCodecWKC::decode` heap-overflow (WebProcess, page-reachable vía TextDecoder).
- Firmware cifrado: `repos/fw23` (23.0.1, 299 NCAs) y `Firmware.23.5.0, switch 1.zip`
  (238 NCAs). **Headers cifrados (sin magic "NCA2")**. Sin keys de Switch 2.

## BLOQUEO DECISIVO

Sin entrada nativa en la Switch 2 (kaiHEN/modchip/23.0.1) no hay: dump de keys, ni
descifrado de firmware, ni análisis de `fs`, ni kaiHEN. Es criptografía + frontera de
proceso, no esfuerzo.

## Árbol de fallbacks (con estado)

1. fs (variantes de caché) → BLOQUEADO (requiere dump vía kaiHEN / keys).
2. nvdrv (GPU) → sin WebGL/Vulkan en applet; nombre ausente; sin binario. SIN VERIFICAR, baja alcanzabilidad.
3. audio → WebAudio activo; bug de sysmodule requiere dump. SIN VERIFICAR.
4. parsers de datos (acc/Mii/imágenes) → imagen = WebProcess (ya ARW); Mii/acc no page-reachable. BAJO.
5. USB host → requiere Pi gadget. SIN EMPEZAR (hardware).
6. kernel syscalls → sin bug público. BLOQUEADO.
7. segundo bug WebKit → ACTIVO (fuzzer), pero WebProcess-only (no cruza al sysmodule).
8. parsers de savegame → requiere juego. N/A.

## Decisión resuelta (respuesta del usuario)

**NO hay entrada nativa** (23.5.0, sin modchip, sin kaiHEN). Vías 1–6 y 8 marcadas
**BLOQUEADAS** (requieren entrada nativa / dump / keys). Única vía activa sin hardware:
**#7 segundo bug WebKit** (WebProcess-only; no cruza al sysmodule, pero es el único
trabajo realizable y se documenta).

## Ruta activa v220 (2026-12-06)

- **`File::m_path` forjado → `wkcFileFOpenPeer`**: SIN VERIFICAR; pendiente de un run.
  - **v219 (19:09Z) midió el layout real**: para los 8 paths, el finder localizó el
    `optional<int64_t>` en `+0x90` (int64 ms ≈ `Date.now()`, bool 1 en +8), y
    `m_name` en `+0x88` con `StringImpl` válido: `len == path.length` y refcount 4.
    Por el orden de `File.h`, `m_path = +0x78` y `m_relativePath = +0x80`.
    El único fallo fue la comprobación de contenido de `implHead` (asumía 8 bytes
    y exigía que el buffer de datos estuviera en la misma banda del heap).
  - **v220**: `implHead` usa el flag `m_hashAndFlags` (`+0x10`, bit 2 = 8-bit) para
    leer los caracteres con la anchura correcta; ya no exige banda para el buffer.
    El resto de la cadena no cambia: forja `m_path = StringImpl`, `m_name = 0`,
    limpia el optional, llama `lastModified` (stat) y sube el contenido con
    `FormData`/XHR síncrono a `/exfil?p=...`.
  - **v219d (19:17Z) refutó insertar la SD después de pulsar RUN EXPLOIT**: el aviso
    del sistema recargó el applet a los 3 s; la espera de 60 s sí reanudó (19:18:29),
    pero el heap ya estaba alterado: `arw-offset off:-13376 inRange:0`,
    `arw-unreachable`, `arw-bail P_unreachable` y `all-done ms:62384`. El applet
    sobrevivió, pero no hubo ARW ni `fileX-*`. La SD debe estar puesta al arrancar,
    el aviso se cierra antes de abrir el portal, y la cadena debe correr de inmediato
    (`SD_WAIT_SECS=0`), como en el run bueno de 19:09Z.
  - Servidor: `POST /exfil` guarda el body crudo en `exfil_<ts>.bin` y lo registra.
  - Requiere un fichero conocido en la SD: `sdmc:/ns2probe.txt` (o `sd:/ns2probe.txt`).
  - Si el run no produce `fileX-lm`, la ruta se marca REFUTADA con la evidencia del
    beacon (sin asumir que el fallo es del layout).

## Resultado v220 (primer boot, 19:59 2026-12-06) + giro "sin SD"

- Arel corrió v220 en su consola (queda en `research/log.md`, commit `038c58e`,
  en `main`): `start v=220` → `arw-COMPLETE marker=21575241 len=16777216` →
  `all-done ms=3047`.
- `fileX-start n=8` y luego **8× `fileX-find` + `fileX-badstr`**
  (`fileX-done n=16`, 2× `fileU-err`). **Sin `fileX-forged`, sin `fileX-lm`, sin
  `fileX-post`**; `runs/exfil/` vacío.
- **Layout CONFIRMADO en 23.5.0** (idéntico en los 8 paths): `File*` en
  `0x2e:d2897b10`, optional `lastModified` en `+0x90` (bool en +8), `m_name` en
  `+0x88` = `StringImpl` válido (`0x2e:cbee4800`, len 18, refcount 4, flag
  8-bit, `m_data8 = impl+0x14`).
- **Causa del `badstr`**: el guard `implHead()` del propio probe rechazaba el
  puntero de datos por un tope superior `dp.lo > 0x7FFFFFEF` (el real es
  `0xcbee4814`). Arel lo arregló en `40582b8` y `1bc1f8f` (guard final
  `dp.hi !== hi || dp.lo < 0x10000`), ya en `main`.
- **Giro**: NO hay microSD disponible. La SD solo era el fichero-marcador del
  oráculo de lectura; el objetivo macro (kaiHEN) no depende de la SD. Se
  "socavan" todas las rutas sin SD (workstream A escape bsd, lectura por
  `rom:/`/`save:/`, segundo bug WebKit, fuzzer) antes de volver a la SD como
  último recurso.

## A2.1 (2026-12-06, v223) — el grafo del XHR no expone el peer nativo

- Vuelo v223 (20:38Z): `a2-done n:64`, 63 handles. La única vtable de módulo
  es la del **propio XHR** (`0x8a10`, PAC-firmada); el resto son punteros de
  heap (banda `0x55`) que el clasificador marcó como "vtable" por error.
- Los "handles" son flags DOM (`0x800` = `m_readyState`, `0x101`, `0x2f`,
  `0x40403`), **no** handles de servicio `nn::sf`.
- El clasificador de vtable no contempla punteros PAC-firmados (`hi` = tag, no
  banda); aun corrigiéndolo, la única vtable de módulo sigue siendo la del XHR.
- **A2.1 queda AGOTADA**: caminar el grafo del XHR no da la sesión ni el peer.
  Coincide con la conclusión de Arel (OUNCE v211-v236).
- Siguiente lever (sin SD): A2.2 vía **call virtual controlado + nombre→dirección**
  (primitivo propio, distinto del de Arel) o A2.3 (auditar el NSO de `bsd` de
  Switch 1; falta el binario).

## Superficie IPC JS-reachable (2026-12-06, `ipc-surface` v1)

- 6 subidas multipart (1/4/16/64/256/1024 partes, 4 KB..4 MB): **6/6 OK**
  (`ipc-up st:404`, `ipc-done`), sin crash ni reboot. El count `vlen` de
  `sendmsg`/cmd 30 no se expone crudo por la vía JS de libcurl.
- A2.2 (call virtual controlado) **REFUTADA**: los slots alcanzables son de
  fuente (`FontFace`/`Client`/`CSSFontFaceSource`), no CMIF.
- El dump de Switch 1 **no trae el NSO de `bsd`** (`02d227…nca` es un Data NCA,
  `ProgID 0x0100000000000801`; el resto son dirs vacíos) → auditoría estática
  de vecinos bloqueada.
- Posición: la superficie IPC alcanzable desde JS está agotada; el escape
  sigue necesitando dumps de sysmodule o code-exec nativo.

## CustomJS / CMIF (2026-12-06, sesión de localización)

- **Primitivo CustomJS** documentado en `handoff/FICHA_CUSTOMJS_CMIF.md`:
  `CustomJSCallBackWKC` llama `(*apiPtr)(context, argn, args)` crudo;
  `JSCallbackFunction` lo invoca con 6 args. Falta el invocador (el portal no
  registra API ni tiene `JSCallbackFunction`).
- **`findShell` arreglado**: el descriptor tenía `q3hi=0` y el guard exigía
  `>=1`; ahora `fs2-shell found:1` (base/MOD0 reales). Aplicado en el `slot.js`
  servido (Arel v237).
- **`ex2` arreglado**: acotado a `.data` (`gAppBssLo`), ya no crashea; revela
  el *name→address* de `N2nn2sf6detail13CmifProxyInfoE` →
  `0x76:e8188410`/`e80d4560`/`e80c7c60` (maquinaria CMIF de `nn::sf`).
- Strings `Callback`/`JSCallback` no localizados (i=0: 0; i=3: 0; `ex2` lento).
- Backups: `slot_v225_ours.js` (nuestro exploit), `slot_arel237.js` (Arel),
  `bundle_kaihen_backup.js`, `slot_exploit_v224_backup.html`.

## Vía Arel — pipeline virtual COMPLETO hasta boot image (2026-12-06, 15:48Z)

- Runner completo (`exploit/boot_kaihen.html` + `hen_embed.js` + `bundle_kaihen.js`
  + `bs_input.js`), servido desde el lab. UA del applet 56238.
- Validado en consola: grafo moldeado (`SSV-*`), electo (`ELECTO-CANDIDATE`),
  fakeHost/holder (`PAIR-IDENTITY pass=true`, `PAIR-REPROVED`), `PAIR-UP` y
  banner R/W, `KK:roundtrip=OK`.
- `KK:hen-bin-presente len=224355`, mapeado en `0x500000000`, header NSO
  `0x0304f534e`; `BS:bs-program-id=0x93809158a14c6ace`, `BS:bs:image-verificada`.
- Coincide con `FICHA_ETAPA_KAIHEN_CERRADA` (vuelo #19b). **Todo el universo
  virtual es coherente y el hen es parseable.**
- **Gate restante = ejecución física**: el código del hen debe estar en memoria
  RX real y saltarse vía swap/llamada nativa. El applet es XOM, sin RWX y sin
  sesión `ldr:ro`/`ns:vm` → bloqueado. `bs_input.js` no dispara el swap; el
  pipeline `mem/rop/syscalls` del bundle es PS5 y no ejecuta el NSO del hen.
- **(b) swap probe REFUTADO**: el camino electo sintetiza el perfil
  `NativeExecutable` (bundle línea 1177) y no calcula `__nxFn`/`executableAddress`
  reales (línea 1355). `HTML-V4`+`BUNDLE-V224` confirmados; `SW:` timeout. No hay
  target real que swapear.
- **Forzado real (16:00Z)**: `ATTEMPT-START [1]`→`ELECTO-CANDIDATE`→
  `ATTEMPT-START [2]`, sin `PAIR-UP`, sin `NXEXE`. La composición real no
  promueve el pair: es el muro. Portal restaurado al exploit v224.

## 2026-12-07 — puente Artemis en Switch 2 23.5.0 (savegame)
- Save v2 `hamidashi` inyectado con JKSV en sysNAND de Switch 1 y transferido
  por la vía oficial (misma cuenta, internet, stock) a la Switch 2.
- La demo arranca el launcher; `Y` levanta HTTP en `0.0.0.0:8080`.
  `GET /status` → 200 `n2h HTTP server (hamidashi)`.
- `POST /eval` (Lua) verificado: `game_id=hamidashi`;
  `main_base=0x1cf3805000`, `sdk_base=0x1d26006000` (ASLR: cambian por run).
- **BUG:** `n2h.peek` = `destructive_read` (escribe tag `3` en `a+8`).
  `peek(main_base)` → página RO → data abort; el juego se cierra. No usar
  `peek` sobre código; solo buffers propios.
- Red: DNS del portal (`dns_lab.py`, todo → `192.168.1.75`) mantiene la consola
  sin resolución externa (sin Nintendo); el 8080 va por LAN. `dns_forward.py`
  (DNS normal) probado pero NO activado.
- Siguiente: `alloc`+`poke`+`peek` en buffer propio, `call_deep` inocuo, y luego
  el escape `fs`/RO de ns2jb portado con `n2h.sdk`/`n2h.call_deep`.

### 2026-12-07 (2) — primitivas y `fs`
- Lectura **no destructiva** confirmada: `n2h.run_chain(function(E) E:peek(src,dst) end)`
  + `n2h.peek(dst)` sobre buffer propio (`0xdeadbeef` round-trip).
- `fs` singleton @ `sdk_base+0xcc92c0`; `[fs+0x20]→proxy=fs+0x70`;
  `[proxy+0x18]=domain_id=0x8f`; vtable `0x418502ee50`; `[fs+0x538]→fs+0x5a0`
  (pool vacío). Permite hablar con el CMIF de `fs` desde la sesión del juego.
- **Código XOM:** `socket_get_last_error` lee un thunk (`0x1407f26c`), pero
  `acos`, `svc_send_sync` y `malloc` leen 0. No hay dump/desensamblado desde
  userland; solo ejecución vía `call_deep`.
- El "0x301" de ns2jb = buffer de 0x301 B en `IFileSystem.GetEntryType`
  (path `/..\`), no comando CMIF; parcheado en 23.5.0 según análisis previo
  (**sin verificar en esta consola**).
- Puente userland completo. Para RO/kaiHEN falta un **bug nuevo** en
  `fs`/`ncm`/`ldr`; el único camino disponible es fuzzing black-box del CMIF
  de `fs` desde esta sesión (riesgo: crash del sysmodule → cierre; sin NAND).

### 2026-12-07 (3) — exfil en bloque y `http2.lua`
- **Exfil en bloque confirmado:** `socket_socket/bind/listen/accept/send` en el
  puerto 9090 volcó 8192 B del singleton `fs` a `dump_fs_2000.bin`. El kernel
  valida el puntero de origen (`send`), así que una dirección mala da `EFAULT`,
  no crash.
- **Frágil:** un segundo listener en el mismo run (`bind=-1`, puerto en
  TIME_WAIT) tumbó el HTTP; cerrar fds de sockets extra interfiere con el
  servidor. No usar listeners adicionales.
- **`http2.lua` preparado** (copia de `http.lua`): `handle(..., cfd)`,
  `GET /rd?addr=&len=` (envía crudo por `socket_send` sobre el fd del cliente) y
  `POST /wr?addr=` (body → `write_bytes`). El launcher lo carga como
  `save:/http2.lua` (no está en `protected_files`). Falta subirlo por `/save` y
  reiniciar.
- Del dump `fs`: domain id pasó de `0x8f` a `0x88` (cambia por sesión);
  `fs+0x690..0x6a8` contiene la tabla de caracteres de ruta
  `: * ? < > | / \`; `fs+0x548 = 0x0000000300000010` (posible handle/ID, no
  validado). Siguiente: volcar la vtable/proxy info del SDK y enumerar comandos.

### 2026-12-07 (5) — símbolos del SDK y muros
- `http2.lua` + `/rd` estables; dumps del SDK en `sdk_rodata/` y `sdk_sym/`.
- String table del SDK en `sdk+0x800000..0xa65000`: nombres C++ manglados.
  `_ZN2nn2fs12GetEntryTypeEPNS0_18DirectoryEntryTypeEPKc` @ `+0x840b73`;
  `_ZN2nn2fs14CommitSaveDataEPKc` @ `+0x86592f`; vtables de
  `save::IFileSystem` y `FileSystemServiceObjectAdapter`.
- `vt` (proxy+0) = `CmifProxy<fssrv::sf::IFileSystemProxy>` (typeinfo).
  `obj` (`fs+0x4f0`) = `HipcSimpleClientSessionManagerBase<...FileSystemProxy...>`.
- Candidato de dynsym en `sdk+0x700068` (24 B/entry) pero el `st_name` no
  resuelve contra el string table; `.dynstr` real sin localizar. Sin direcciones
  de `GetEntryType` todavía.
- Muro: 23.5.0 parchea el escape OS de ns2jb; no hay reemplazo público. El
  puente Artemis es userland del juego. kaiHEN exige una consola en 23.0.1 o un
  bug nuevo de `fs`/`ncm`/`ldr` (investigación sin plazo).

### 2026-12-07 (6) — inventario de servicios y `IProgramRegistry`
- El SDK del juego incluye `fs`, `hid`, `settings`, `notification`, `lm`, `err`,
  `sf`, `os`, `socket`, `nifm`; **no** `ldr` ni `ncm`. El path no-`fs` queda
  limitado; no hay acceso al cargador desde este proceso.
- Dentro de `fs`, nueva superficie: `fssrv::sf::IProgramRegistry` y la API
  pública `nn::fs::RegisterProgram`/`UnregisterProgram`/
  `GetProgramRegistryServiceObject`. Vtable/typeinfo en `sdk+0xc2af18`,
  wrappers desde el índice 9. El objeto no está en el singleton `fs`.
- Hipótesis: `RegisterProgram` está limitado a loader/sistema (`PermissionDenied`
  para un juego). Si no lo está, permitiría registrar un programa con nombre/ruta
  controlados: nueva primitiva hacia el dominio del loader.
- Siguiente: localizar/crear el objeto `IProgramRegistry` y probar
  `RegisterProgram` con un ID benigno; si devuelve permiso denegado, la vía se
  cierra sin FS ARW.

### 2026-12-07 (7) — dynsym resuelto y límite de APIs públicas
- Dynsym real en `sdk+0x700068` (24 B/entry); `.dynstr` en `sdk+0x940796`
  (`D=0x75fd546796`); typeinfo/vtable resueltos (`IProgramRegistry` val=`0xc2aee0`).
- Las APIs públicas `nn::fs` (`GetEntryType`, `RegisterProgram`,
  `GetProgramRegistryServiceObject`) **no** están en el dynstr: son locales y el
  `.symtab` está stripped. No hay dirección directa.
- El SDK del juego no trae `ldr`/`ncm`; `IProgramRegistry` es la vía FS nueva,
  pero el objeto no está en el singleton y `RegisterProgram` probablemente es
  `PermissionDenied` para un juego.
- Siguiente (investigación): GOT/dynamic del main module (MOD0) para localizar
  imports, o fuzzing de los comandos FS existentes. Sin plazo garantizado.

### 2026-12-07 (8) — inventario real de imports del main
- Imports del main: `audio` 36, `os` 34, `hid` 9, `fs` 9, `mem` 8, `vi` 7,
  `swkbd` 6, `time` 4, `diag` 3, `account` 3, `util` 1.
  **No** `ncm`/`ldr`/`settings`/`nifm`/`socket`/`spl`.
- `fs`: `MountSaveData`, `OpenFile`, `ReadFile`, `CloseFile`, `CommitSaveData`,
  `GetFileSize`, `MountRom`, `QueryMountRomCacheSize`,
  `EnableDefaultGlobalFileDataCache`. **No** `GetEntryType`/`RegisterProgram`.
- Conclusión: superficie real mínima; no hay cargador/content manager/settings
  desde este juego. La única vía privilegiada es `fs` (0x301 parcheado) o un bug
  de kernel. El puente userland no escala a kaiHEN sin una vulnerabilidad nueva.

### 2026-12-07 (10) — `OpenFile` y patrón `0x301`
- `OpenFile` candidato `sdk+0x1edd90`: `Result=0`, handle `0x120` para rutas
  válidas e inválidas; probablemente normaliza al root o es
  `MountSaveData`/`OpenFileSystem`. `0x1ee100` tumbó el proceso (ABI distinta).
- Patrón exacto del `0x301` (ns2jb): path que empieza por `/..\` + runs `/`/`A`
  hasta >0x300; el servidor FS copia el path normalizado en un buffer de 0x301.
- Siguiente: reiniciar consola y probar `OpenFile` con `/..\` + longitudes
  0x300/0x301/0x400/0x800. Si comparte el normalizador, es el bug; si devuelve
  error, el parche cubre `OpenFile`.

### 2026-12-07 (11) — `CommitSaveData`: abort del SDK, lead refutado
- `CommitSaveData("save")` → 0; `"AAAA"`, `"A"*0x100/0x300/0x400` → abort.
  Es el abort documentado del SDK ante un nombre de montaje inválido
  (`inject.lua`: “the SDK bitches and aborts on an invalid mount name”), no un
  overflow de longitud. Lead cerrado.
- `OpenFile` (`sdk+0x1edd90`) devuelve handle `0x120`; `0x1ee100` es el
  candidato a `ReadFile` (el crash anterior fue por pasar un puntero como
  handle). Siguiente: probar `ReadFile(out, 0x120, 0, buf, 0x20)` y verificar
  que el buffer contiene el fichero.

### 2026-12-07 (12) — CMIF crudo a la sesión `IFileSystem`
- `0x1edd90` devuelve un handle de **sesión IFileSystem** (`0x120`), no de
  fichero; `ReadFile` con ese handle crashea (tipo incorrecto).
- ns2jb usa `pathRequest(7, input, addr, 0x301)` = `IFileSystem::GetEntryType`
  con descriptor de path de 0x301. Layout CMIF: header `0x10004`, wordcount 8,
  descriptor `(size<<16 | addr_hi)` en offset 8, addr low en 12; `SFCI`+cmd en
  offsets 16/24.
- Siguiente: reiniciar; obtener TLS message buffer
  (`get_message_buffer_on_tls` 0x384fb0), escribir el packet en TLS y
  `svc_send_sync(0x120)` con path `/..\`+relleno 0x301. Si el parche cubre
  `GetEntryType`, devolverá error; si no, overflow.

### 2026-12-07 (13) — handle de sesión FS
- `0x120`/`0x800` no son handles de kernel (`svc_send_sync` → `E401`). El
  escaneo `svc_send_sync` 0..0x3f con request vacío crasheó: existe un handle
  de sesión válido en ese rango (probable FS).
- Siguiente: reiniciar; leer `fs+0x570..0x900` (HipcClientSession) y buscar el
  handle real; probar candidatos uno a uno. Luego domain request object `0x120`
  / cmd 7 con path `0x301`.

### 2026-12-07 (14) — CMIF crudo bloqueado por el handle
- Candidatos `0x4/0x5/0x6/0x5cd6/0x5cd8/0x2e6b` → `svc_send_sync` devuelve
  `E401`; son object IDs/IDs de tabla, no handles de kernel.
- El handle real está en el `HipcClientSession` del SDK, no expuesto en el
  singleton `fs` ni en el objeto del heap leído.
- `OpenFile` (`0x1edd90`) con `/..\` hasta 0x400: sin crash. `CommitSaveData`
  inválido: abort del SDK (refutado).
- El CMIF crudo al `GetEntryType` queda bloqueado sin RE del
  `HipcClientSession` (campo `Handle` o método `SendSyncRequest`).

### 2026-12-07 (4) — bulk R/W estable y dumps
- `http2.lua` cargado desde el save: `GET /rd?addr=<dec>&len=<n>` devuelve
  memoria cruda por el socket del cliente (probado con `ARTEMIS-RD-TEST`);
  `POST /wr?addr=<dec>` escribe el body. Sin listeners extra.
- Dumps guardados: `dump_fs2.bin` (fs 0x2000), `dump_vt2.bin` (vtable proxy
  0x4000), `dump_objvt2.bin` (vtable obj 0x4000), `dump_sdk_c28000.bin`
  (0x8000), `dump_sdk_c55000.bin` (0x2000).
- Direcciones de esta sesión: `main=0x122f605000`, `sdk=0x1261e06000`,
  `fs=0x1262acf2c0`, `proxy=fs+0x70`, `vt=0x1262a2ee50`, `dom=0x88`.
- La vtable del proxy es una tabla de ~100 punteros a código del SDK
  (`sdk+0x1d1e28…`); `obj` (`fs+0x4f0`) apunta a tablas de descriptores en
  `sdk+0xc2b130`/`0xc55908` con pares `{id,count}` y punteros a métodos.
  Sin símbolos ni strings: mapear comandos CMIF requiere RE manual.
- Estado: puente userland completo + herramientas de volcado; RO/kaiHEN sigue
  bloqueado por falta de un bug nuevo en `fs`/`ncm`/`ldr` (0x301 parcheado).
