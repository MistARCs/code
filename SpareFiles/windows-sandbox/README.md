# Windows Sandbox lab

Checks that the Windows build runs on a **clean Windows**: Windows Sandbox
starts a fresh, throwaway Windows each time, without the developer tools,
runtimes or settings of this machine. Nothing is compiled inside the sandbox.

| file | what it does |
|---|---|
| `build.ps1` | builds `mistarcs.exe`, the native plugins (`.dll`) and the WASM plugins (`.wasm`) on this machine into `target\sandbox\app` |
| `run.ps1` | builds (unless `-SkipBuild`), writes the sandbox configuration, starts Windows Sandbox, waits for the result and prints it |
| `mistarcs-lab.wsb.template` | the sandbox configuration; `run.ps1` fills in the host paths (`target\sandbox\mistarcs-lab.wsb`) |
| `test.ps1` | runs inside the sandbox at logon (Windows PowerShell 5.1), writes `target\sandbox\results\result.txt` and `done.txt`, then shuts the sandbox down |

Mapped into the sandbox: the build (read-only), this folder (read-only), the
results folder (writable). Clipboard, printer, audio, video and the GPU are
off.

```powershell
pwsh SpareFiles\windows-sandbox\run.ps1
```

Requirements: Windows 10/11 Pro or Enterprise with the optional feature
"Windows Sandbox" enabled; only one sandbox can run at a time.

## What the test does

Twice, once with the native plugins and once with the WASM plugins:

- `mistarcs --version` on the fresh system (a missing runtime DLL shows up
  here as exit code `0xC0000135`)
- `init`, `plugins list` (all 10 plugins active)
- three local nodes: `node test`, put 20 MB (k=2 of 3), one node wiped:
  health DEGRADED, restore byte-identical, repair, healthy
- the WSL lab (`SpareFiles/wsl-testlab`), if the sandbox can reach it: it
  tries the WSL address and the sandbox's gateway on the S3, WebDAV, SFTP and
  FTP ports, adds a node for every open one, runs `node test` and a restore
  from the lab nodes

## Reaching the WSL lab

Windows Sandbox has its own network. The lab's S3 and WebDAV servers listen
on `127.0.0.1` inside WSL, so the sandbox cannot reach them; SSH (2222) and
FTP (21) listen on all addresses of the WSL machine. Whether the sandbox can
reach the WSL address at all depends on the host's virtual networks; the
result file says which ports were open.

## Result (2026-12-22, Windows 11 Enterprise 10.0.26100 in the sandbox)

- First run: **the program did not start** on the clean system (exit code
  `0xC0000135`): the Visual C++ runtime is not installed there. Fixed with
  `.cargo/config.toml`, which links the C runtime statically into
  `mistarcs.exe` and the native plugins on Windows.
- Then 20 of 20 checks passed, with the native plugins and with the WASM
  plugins: start, `init`, 10 of 10 plugins active, `node test`, put 20 MB
  (k=2 of 3), one node lost: DEGRADED, restore byte-identical, repair,
  healthy.
- The WSL lab was not reachable from the sandbox (no open port on the WSL
  address or the gateway), so the lab nodes were skipped.
