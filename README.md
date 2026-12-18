# Argus

[Argus](https://argustask.com/) is a [Wox](https://www.woxlauncher.com/) plugin that brings the Argus task manager into your launcher. It lets you view a system overview, search and sort processes, inspect process details, review usage history and trends, and search Windows services and startup items.

![Argus plugin in Wox showing the argus help command](screenshot.jpg)

## Requirements

- Windows
- Wox 2.0.4 or later
- Argus task manager installed and running (keeping it in the system tray is enough)
- Argus v0.9.0 or later is recommended: window titles in process details and the **Copy window titles** action require v0.9.0 or later. Older versions remain supported without window titles
- **Allow AI client access** enabled in the Argus settings
- If `argus.exe` is not detected automatically, set its path in the plugin settings

## Install

```shell
wpm install Argus
```

## Usage

Type `argus` in Wox, followed by an optional command or process name. Run `argus help` to see usage and examples directly in Wox.

| Command | Description |
| --- | --- |
| `argus` | Show the system overview and the processes using the most resources. |
| `argus <name>` | Search processes by name, for example `argus chrome`. |
| `argus <resource> [name]` | Sort processes by `cpu`, `mem`, `gpu`, `disk`, or `net`, optionally filtering by name. `memory` and `network` are accepted as aliases. |
| `argus pid <pid>` | Show details for a process, for example `argus pid 1234`. |
| `argus history [range] [sort]` | View usage history. Ranges are `today`, `yesterday`, `7d`, `30d`, `1h`, `24h`, a date such as `2026-12-13`, or a point in time such as `2026-12-13 14:30` or `14:30`. Sort keys are `cpu`, `peak`, `mem`, `disk`, `net`, and `gpu`. Defaults to `yesterday`, sorted by `cpu`. |
| `argus trend [range] [metric]` | Show metric trends over time. Ranges are the same as for `history`; metrics are `cpu`, `temp`, `power`, `mem`, `gpu`, `disk`, `net`, and `battery`. Defaults to `24h` and `cpu`, for example `argus trend 7d cpu`. |
| `argus services [state] [name]` | Search Windows services. State can be `running`, `stopped`, or `all`; a name filter is optional. |
| `argus group [sort] [name]` | Group processes by program name, with an optional sort resource and name filter. |
| `argus startup [name]` | Search startup items, optionally filtering by name. |
| `argus help` | Show usage and examples. |

Depending on the selected result, available actions include opening Argus, viewing process details, sorting by another resource, viewing usage history, copying a PID, program path or window titles, and ending a process. Ending a process requires confirmation by default.

## Settings

- **Path to argus.exe** — Leave empty to detect common install locations and Scoop automatically, or enter the full path to `argus.exe` if it is not found.
- **Result limit** — Maximum number of processes shown (`1`–`50`, default `15`).
- **Confirm before ending a process** — Show a confirmation form before terminating a process (enabled by default).
