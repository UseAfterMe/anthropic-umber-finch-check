# Umber Finch check for macOS

Checks whether Claude Desktop's "Umber Finch" device check left traces on your Mac.

In December 2026, researchers found an encrypted module called Umber Finch inside Claude Desktop. It could collect details about the computer it ran on. An Anthropic employee reportedly described it as a test on some accounts, aimed at account farms and resellers, and said it had been turned off. The module was reported removed in versions 19.39161.8 and 20.3155.2.

## Use

Needs macOS and Python 3.8 or newer. Read `claude_scan_check.py` first, then run it:

```
python3 claude_scan_check.py
```

It checks only the account you're logged in to. It reads Claude's files but never changes them, uses no network, and needs no other packages.

| Option | Purpose |
|---|---|
| `--out FOLDER` | Where to save results (default: `scan-records` next to the script) |
| `--home FOLDER` | Check a different home folder |
| `--app PATH` | Check a specific `Claude.app` |

## What it checks

- **App:** whether the installed app, or an update waiting to install, contains the module
- **Record files:** `umber-finch.json`, `umber-finch-2.json` and `umber-finch-3.json` in Claude's data folder
- **Logs:** `[umber-finch]` lines, and each launch of an affected version

Affected versions: 19.28495.x, 19.39161.0 to 19.39161.7, 19.56994.x, 20.3155.0 and 20.3155.1. 20.5529.0 is also treated as affected, but has only been reported on Windows.

## Results

| Exit code | Meaning |
|---|---|
| 0 | No trace found |
| 1 | Traces found: the check started, was activated, or ran |
| 2 | Could not tell, for example because the logs don't go back far enough |
| 3 | The results could not be saved |

Every scan saves a text log. If anything Umber Finch is found, even just a mention in Claude's logs, it also saves a zip of the evidence with a SHA-256 checksum for each file.

**Don't post these files publicly.** The log includes your computer and account names. The zip includes Claude's logs, and may include keys and an account hash.

## Limits

- No trace is not proof that nothing ran. Logs and records can be deleted or incomplete.
- The record names and their meanings come from other people's research, not from watching the module run.
- It only recognises this module by name, so it won't find a similar check under another name.
- It has been run on one real Mac, where it found no trace. Detection has only been tested with made-up files.

## Tests

```
python3 -m unittest
```

## Credits

It relies on findings from [LayoutXML/Umber-Finch-check](https://github.com/LayoutXML/Umber-Finch-check), which documented the record files and log lines, and on research by [LiteLoaderCC](https://github.com/LiteLoaderCC/claude-risk-control-report) and [B1anYu](https://github.com/B1anYu/claude-telemetry-audit).

Not affiliated with Anthropic.
