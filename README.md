# Umber Finch check for macOS and Windows

Checks whether Claude Desktop's "Umber Finch" device check left traces on your computer.

In December 2026, researchers found an encrypted module called Umber Finch inside Claude Desktop. It could collect details about the computer it ran on. An Anthropic employee reportedly described it as a test on some accounts, aimed at account farms and resellers, and said it had been turned off. The module was reported removed in versions 19.39161.8 and 20.3155.2.

## Use

Needs Python 3.8 or newer. The same script works on both systems. Read `claude_scan_check.py` first, then run it.

macOS:

```
python3 claude_scan_check.py
```

Windows (PowerShell or Command Prompt, no administrator rights needed):

```
py claude_scan_check.py
```

If Windows can't find `py`, install Python from [python.org](https://www.python.org/downloads/windows/).

It checks only the account you're logged in to. It reads Claude's files but never changes them, uses no network, and needs no other packages.

| Option | Purpose |
|---|---|
| `--out FOLDER` | Where to save results (default: `scan-records` next to the script) |
| `--home FOLDER` | Check a different home folder, including a copy of one from the other system |
| `--app PATH` | Check a specific app: `Claude.app`, or on Windows the folder that contains `resources` |

## What it checks

- **App:** whether the installed app contains the module (on macOS, also any update waiting to install)
- **Record files:** `umber-finch.json`, `umber-finch-2.json` and `umber-finch-3.json` in Claude's data folder
- **Logs:** `[umber-finch]` lines, and each launch of an affected version

On Windows it looks in `%APPDATA%\Claude`, `%LOCALAPPDATA%\Claude-Data`, `%LOCALAPPDATA%\Claude\logs` and the Microsoft Store copies of those folders. It finds Store installs through the registry, which it only reads.

Affected versions: 19.28495.x, 19.39161.0 to 19.39161.7, 19.56994.x, 20.3155.0 and 20.3155.1. 20.5529.0 is also treated as affected, but has only been reported on Windows.

## Results

| Exit code | Meaning |
|---|---|
| 0 | No trace found |
| 1 | Traces found: the check started, was activated, or ran |
| 2 | Could not tell, for example because the logs don't go back far enough |
| 3 | The results could not be saved |

Every scan saves a text log. If anything Umber Finch is found, even just a mention in Claude's logs, it also saves a zip of the evidence with a SHA-256 checksum for each file.

**Don't post these files publicly.** The log includes your computer and account names. The zip includes Claude's logs, and may include keys and an account hash. On macOS only your account can open them. On Windows they get the permissions of the folder they're saved in, so don't save them to a shared folder.

## Limits

- No trace is not proof that nothing ran. Logs and records can be deleted or incomplete.
- The record names and their meanings come from other people's research, not from watching the module run.
- It only recognises this module by name, so it won't find a similar check under another name.
- It has been run on one real Mac, where it found no trace. It has not been run on a real Windows computer yet. Detection has only been tested with made-up files.
- The Windows folder locations come from the original project, and the log format is assumed to match macOS.

## Tests

```
python3 -m unittest
```

On Windows, use `py -m unittest`.

## Credits

It relies on findings from [LayoutXML/Umber-Finch-check](https://github.com/LayoutXML/Umber-Finch-check), which documented the record files and log lines, and on research by [LiteLoaderCC](https://github.com/LiteLoaderCC/claude-risk-control-report) and [B1anYu](https://github.com/B1anYu/claude-telemetry-audit).

Not affiliated with Anthropic.
