# erim-mms

Implementação nativa em **C++23** de **Servidor VMD e Cliente MMS (ISO 9506-1/2 / IEC 61850-8-1)** com pilha OSI completa, codificador/decodificador **ASN.1 BER** binário, suporte completo a **tipos customizados (`SEQUENCE`)**, **arrays (`SEQUENCE OF` / `array<T,N>`)**, **TLS (IEC 62351)**, daemons simétricos por diretório (`erim-mms-cli`) e interface gráfica nativa Win32 Dark (`erim-mms-gui`).

---

## Principais Recursos

- **Protocolo MMS real sobre TCP / IPv4 + IPv6 + TLS (IEC 62351):**
  - RFC 1006 TPKT → RFC 905 COTP Class 0 (TPDU até 8192 B + segmentação `EOT`) → ISO 8327 Session → ISO 8823 Presentation → ISO 8650 ACSE (`AARQ`/`AARE`) → ISO 9506-2 MMS (`Initiate`, `Conclude`, `Identify`, `GetNameList`, `GetVariableAccessAttributes`, `Read`, `Write`, `InformationReport`, `FileDirectory`, `FileOpen`, `FileRead`, `FileClose`, `FileDelete`, `ObtainFile`).
  - TLS nativo via **Windows SChannel/CNG (RSA-2048 auto-assinado automático)** no Windows e **OpenSSL** no Linux/macOS.
- **Transferência de Ficheiros Grandes (ISO 9506-2 & `OCTET STRING`):**
  - **Streaming em blocos de 64 KB** (`--files`, `--upload`, `--download`, `--delete-file`) com uso constante de RAM, ideal para oscilografias COMTRADE e firmwares de múltiplos MB sobre TLS.
  - **Escrita/leitura binária direta em `OCTET STRING`:** `--set=Var:@arquivo.bin` e `--save-var=Var=saida.bin` (tag BER `[9]`, segmentação COTP automática até 64 MB).
- **AST VMD Dinâmica & ASN.1 BER Binário:**
  - Escalares ISO 9506 (`bool`, `int8/16/32/64`, `uint8/16/32/64`, `float`, `double`, `bitstring`, `octetstring`, `utf8string`, `visiblestring`, `ia5string`, `utctime`, `gentime`, `oid`, `null`).
  - **Estruturas aninhadas (`SEQUENCE`, tag BER `0xA2`)** e **Arrays (`SEQUENCE OF` / `array<T,N>`, tag BER `0xA1`)** com indexação por colchetes (`SE.Harmonics[2]`) e leitura/escrita composta em JSON (`{...}` / `[...]`) sobre IPC e sobre `WriteRequest` MMS binário.
  - Carregamento (`--load`), descarregamento seletivo (`--unload`) e exportação (`--export`) de arquivos `.asn1`.
- **Arquitetura de Daemons Simétricos (`1 daemon por -d <dir>`):**
  - **Server Daemon (`-m daemon` / `-m server`):** VMD AST + servidor TCP/TLS MMS + canal IPC (`Named Pipe` no Windows / `Unix Domain Socket` no Unix) + agendador `BufTm` de `InformationReport` on-change.
  - **Client Daemon (`-m client`):** Pool persistente **multi-servidor** (`--connections`), seletor `#<id|alias>.<variavel>` para desambiguar servidores com o mesmo modelo, e gravação contínua de relatórios em `<dir>/reports.log` e `<dir>/reports.jsonl`.
- **Dois binários sincronizados:**
  - **`erim-mms-cli`** — CLI completo + modo REPL interativo + saída `--json`.
  - **`erim-mms-gui`** — Interface gráfica nativa Win32 + GDI+ Dark Theme (Windows 11 DWM Dark, System Tray, explorador VMD/AST, pool multi-servidor, feed ao vivo de `InformationReport`), integrada em tempo real aos mesmos daemons do CLI.

---

## Instalação (Windows)

Baixe na página de [**Releases**](https://github.com/Eriking21/erim-mms/releases):

1. **Instalador Universal (`.msi`) — Recomendado:**
   - Detecta automaticamente Windows 64-bit (`win64`) ou 32-bit (`win32`).
   - Instala em `C:\Program Files\ErimCompany\erim-mms`, adiciona ao `PATH` do sistema e cria atalhos no Menu Iniciar.
2. **Portátil (`.zip`):**
   - Zero dependências externas (CRT estático `/MT`). Extraia e execute `erim-mms-cli.exe` / `erim-mms-gui.exe` (ou rode `install.ps1` para adicionar ao `PATH` do usuário).

---

## Uso Rápido (CLI)

```powershell
# 1. Subir dois servidores MMS (Subestação Norte IPv4 + Subestação Sul IPv6 c/ TLS)
erim-mms-cli -m daemon -p 10201 -d C:\se_norte -a "SE.Meter.V:float:120ms,SE.Meter.Freq:float:120ms,SE.Harmonics:array<float,4>:100ms"
erim-mms-cli -m daemon -p 10202 -d C:\se_sul --tls -a "SE.Meter.V:float:120ms,SE.Breaker.Pos:bool:50ms"

# 2. Subir 1 daemon cliente conectado aos dois servidores com aliases
erim-mms-cli -m client -d C:\despacho -u "127.0.0.1:10201:norte,mmss://[::1]:10202:sul" --connections

# 3. Subscrever InformationReport on-change
erim-mms-cli -m client -d C:\despacho --report="#norte.SE.Meter:100ms,#norte.SE.Harmonics:100ms,#sul.SE.Breaker.Pos:50ms"

# 4. Escrita composta SEQUENCE (BER 0xA2) e ARRAY (BER 0xA1) + leitura indexada
erim-mms-cli -m client -d C:\despacho --set='#norte.SE.Meter:{"V":231.5,"Freq":60.0}'
erim-mms-cli -m client -d C:\despacho --set='#norte.SE.Harmonics:[1.5,2.5,3.5,4.5]'
erim-mms-cli -m client -d C:\despacho --set='#norte.SE.Harmonics[2]:9.25'
erim-mms-cli -m client -d C:\despacho -g "#norte.SE.Harmonics,#norte.SE.Harmonics[2],#sul.SE.Meter.V" --json

# 5. Transferência de ficheiros grandes (ISO 9506 File Transfer 64 KB streaming & OCTET STRING)
erim-mms-cli -m client -d C:\despacho --upload="#sul:C:\dados\osc5mb.dat=comtrade/osc5mb.dat"
erim-mms-cli -m client -d C:\despacho --files="#sul"
erim-mms-cli -m client -d C:\despacho --download="#sul:comtrade/osc5mb.dat=C:\dados\out.dat"
erim-mms-cli -m client -d C:\despacho --set="#norte.SE.Blob:@C:\dados\firmware.bin"
erim-mms-cli -m client -d C:\despacho --save-var="#norte.SE.Blob=C:\dados\firmware_out.bin"

# 6. Exportar AST para .asn1 e encerrar daemons
erim-mms-cli -d C:\se_norte -e C:\se_norte\modelo.asn1
erim-mms-cli -l
erim-mms-cli -s all
```

---

## Integração com `erim_snapshot` e `erim_tickets` (`MmsClientDevice` & `MmsServerDevice`)

A biblioteca `erim_mms_core` expõe em [`includes/mms_gallery.hpp`](includes/mms_gallery.hpp) duas derivadas de `erim::snapshot::VirtualDevice` sobre [`erim_snapshot`](../erim-snapshot) e [`erim_tickets`](../erim-tickets):

- **`MmsClientDevice`:** os 6 métodos virtuais (`connect`, `disconnect`, `pull`, `push`, `push`, `sync`) ficam 100% dedicados ao ciclo SCADA em tempo real (batching de `ReadRequest`/`WriteRequest` em `sync()`, codec directo BER ↔ `Unified_t` via `Snap::type` inline de 8 bytes, e `InformationReport` on-change directo para `Snap::pipe[0]`). Os serviços de protocolo (`identify`, `get_name_list`, `request_report`, `file_directory`, `download_file`, `upload_file`, `delete_file`) são métodos próprios sobre a mesma `MmsConnection` TCP/TLS, aceitando opcionalmente `Snap* progress_snap` para barra de progresso lock-free na HMI (`erim_musa`).
- **`MmsServerDevice`:** expõe directamente `Snap*` da `Gallery` numa porta TCP/TLS MMS (`Read [4]` lock-free sobre `Snap::pull()`, `Write [5]` directo no `Snap`, `InformationReport` on-change via `subscribed_vars` + `sync()`, e ISO 9506-2 File Transfer em streaming contínuo de 64 KB).

---

## Compilando do Código-Fonte

Requisitos: **CMake ≥ 3.28**, **Clang (C++23)**, **Ninja**, e os módulos irmãos [`erim_primitives`](../erim-primitives), [`erim_tickets`](../erim-tickets) e [`erim_snapshot`](../erim-snapshot) ao lado (ou configuráveis via `-DERIM_PRIMITIVES_DIR`, `-DERIM_TICKETS_DIR`, `-DERIM_SNAPSHOT_DIR`).

```powershell
cmake --preset win64 && cmake --build --preset win64 --parallel
cmake --preset win32 && cmake --build --preset win32 --parallel
powershell -ExecutionPolicy Bypass -File .\scripts\build_msi.ps1 -SkipBuild
```

No Linux:
```bash
cmake --preset unix64 && cmake --build --preset unix64 --parallel
```

---

## Licença

MIT License — Copyright © 2026 **ErimCompany (Eriking21)**.
