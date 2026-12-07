# UFI001C Gateway source snapshot

This source tree builds the single-file x64 installer and its offline tests. The matching verified installer is at the repository root.

Licensed under the MIT license; see the repository-root `LICENSE` file. The MIT grant covers this source tree only. The bundled WinpkFilter 3.4.0.1 driver components embedded in the installer EXE are third-party works under the original vendor's terms and are **not** covered by it — read the root `README.md` before redistributing the EXE.

## Rebuild

Use Windows x64, Python 3 and .NET Framework 4.x. Supply the approved WinpkFilter 3.4.0.1 x86 `ndisapi.dll` and x64 driver directory (`ndisrd_lwf.inf`, `ndisrd.cat`, `ndisrd.sys`) whose hashes are pinned in `standalone/build_setup.py`. From the repository root run:

```text
python -I -B -X utf8 source/standalone/build_setup.py --dll <path-to-ndisapi.dll> --driver <path-to-driver-directory>
```

Build and offline tests do not replace clean-machine install, Windows restart, phone HTTPS, or uninstall/network-restoration acceptance.

## Privacy

Machine-specific adapter IDs, captured test MAC/XID values and the local MPW DLL path are replaced with synthetic or portable values in this uploaded snapshot. The installer defines `UFI_STANDALONE`; the excluded legacy console branch is not used.
