# Argus

Argus is a [Wox](https://www.woxlauncher.com/) plugin that brings the [Argus task manager](https://argustask.com/) into your launcher. It lets you view a system overview, search and sort processes, inspect process details, follow GPU and NPU usage, review usage history and trends, and search Windows services and startup items.

![Argus plugin in Wox showing the argus help command](screenshot.jpg)

## Requirements

- Windows
- Wox 2.5.3 or later (required for homepage widgets)
- Argus task manager installed and running (keeping it in the system tray is enough)
- Argus v0.10.0 or later is recommended: NPU usage, NPU sorting and trends, and per-process history require v0.10.0 or later; window titles in process details and the **Copy window titles** action require v0.9.0 or later. Older versions remain supported without those features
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
| `argus <resource> [name]` | Sort processes by `cpu`, `mem`, `gpu`, `npu`, `disk`, or `net`, optionally filtering by name. `memory` and `network` are accepted as aliases. |
| `argus pid <pid>` | Show details for a process, for example `argus pid 1234`. |
| `argus pid <pid> history [range] [metrics]` | Show how one process's usage changed over time. Ranges are the same as for `history` and default to `24h`; metrics are `cpu`, `mem`, `disk`, `net`, `gpu`, and `npu`, defaulting to `cpu` and `memory`, for example `argus pid 1234 history 7d cpu mem gpu`. Ended processes can be queried too. Argus keeps only the busiest processes by default; raise “Processes per frame” in its settings to cover more. |
| `argus history [range] [sort]` | View usage history. Ranges are `today`, `yesterday`, `7d`, `30d`, `1h`, `24h`, a date such as `2026-12-13`, or a point in time such as `2026-12-13 14:30` or `14:30`. Sort keys are `cpu`, `peak`, `mem`, `disk`, `net`, `gpu`, and `npu`. Defaults to `yesterday`, sorted by `cpu`. |
| `argus trend [range] [metric]` | Show metric trends over time. Ranges are the same as for `history`; metrics are `cpu`, `temp`, `power`, `mem`, `gpu`, `npu`, `disk`, `net`, and `battery`. Defaults to `24h` and `cpu`, for example `argus trend 7d cpu`. |
| `argus services [state] [name]` | Search Windows services. State can be `running`, `stopped`, or `all`; a name filter is optional. |
| `argus group [sort] [name]` | Group processes by program name, with an optional sort resource and name filter. |
| `argus startup [name]` | Search startup items and scheduled tasks, optionally filtering by name. Scheduled tasks show when they run, such as at boot, at sign-in, daily, weekly, or monthly. |
| `argus help` | Show usage and examples. |

Depending on the selected result, available actions include opening Argus, viewing process details or process history, sorting by another resource, viewing usage history, copying a PID, program path or window titles, and ending a process. Ending a process requires confirmation by default. Process details include the program's signature status and signer when Argus reports them.

## Settings

- **Path to argus.exe** — Leave empty to detect common install locations and Scoop automatically, or enter the full path to `argus.exe` if it is not found.
- **Result limit** — Maximum number of processes shown (`1`–`50`, default `15`).
- **Detail load limit** — Number of top results that load full details such as the path, file icon, window titles, signature and path-related actions (`0`–`50`, default `15`). Results beyond this limit show basic information; use **View process details** for the rest. Set to `0` to disable detail preloading.
- **Confirm before ending a process** — Show a confirmation form before terminating a process (enabled by default).

## Homepage widgets

On Wox 2.5.3 or later, enable **Homepage** as the start page with widgets turned on, then open the widget editor (search `widgets`) to add any of the Argus cards:

| Widget | Template | Shows | Options |
| --- | --- | --- | --- |
| **System Load** | `gauges` | CPU, memory, GPU and NPU utilization gauges | — |
| **System Readings** | `stats` | CPU, memory, GPU, NPU, disk, network, process, thread, handle and uptime readings; choose which readings to show, the count (up to 12) and their order | — |
| **Top Processes** | `list` | Highest-usage processes with PID and usage | Sort by `cpu`, `mem`, `gpu`, `npu`, `disk`, or `net`; process count `3`, `6`, `9`, or `12` |
| **Usage History** | `charts` | Historical trend line charts from Argus history | Time range `1h`, `24h`, `7d`, or `30d`; metric `cpu`, `temp`, `power`, `mem`, `gpu`, `npu`, `disk`, `net`, or `battery` |

Press Enter on a card to open Argus; card actions can also jump straight to the matching `argus` query, process details, or history trend.
