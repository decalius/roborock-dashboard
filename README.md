# Roborock Dashboard

A web page for controlling one Roborock vacuum. It shows battery, state, session cleaning time and area, the error code, and the floor map. It can start, pause, or dock the vacuum.

The backend is a small FastAPI app that runs the `roborock` command from [python-roborock](https://github.com/Python-roborock/python-roborock). The frontend is one HTML file with no build step.

![Dashboard in light mode, showing made-up vacuum data and a fake floor map](docs/dashboard.png)
![The same page in dark mode](docs/dashboard-dark.png)

The map and readings in these screenshots are fake. The map image is [docs/demo-map.png](docs/demo-map.png); the app doesn't load it or have a demo mode.

## Setup

You need Python 3.13 or 3.14 and a Roborock account with a vacuum already added. python-roborock is pinned to 7.13.0 because the app depends on that version's CLI output and internals. The only model I've used it with is a QV 35A.

```bash
git clone https://github.com/decalius/roborock-dashboard.git
cd roborock-dashboard
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
uvicorn app:app --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000. Click the account status in the top right to sign in with an emailed code, then click **Connect device**.

If you already use the `roborock` CLI, the dashboard uses the same login from `~/.roborock`. You can also sign in from a terminal:

```bash
roborock login --reauth --email YOUR_EMAIL
```

**Connect device** works without configuration when the account has one device. The selection is forgotten when the server restarts, and when you sign in with a different account. If the account has more than one device, you'll get an error asking you to set `ROBOROCK_DEVICE_ID`. To set it permanently, or to choose between several devices, find the ID and export it before starting the server:

```bash
roborock list-devices
export ROBOROCK_DEVICE_ID='YOUR_DEVICE_ID'
```

## Configuration

Settings are read from environment variables at startup.

| Variable | Default | Meaning |
|---|---|---|
| `ROBOROCK_DEVICE_ID` | unset | Device to control |
| `ROBOROCK_CLI` | `roborock` next to the running Python, otherwise from `PATH` | CLI executable |
| `ROBOROCK_TIMEOUT` | `45` | Timeout in seconds for most CLI calls; map downloads always use 60 |
| `MAP_CACHE_SECONDS` | `30` | Seconds to wait after a successful map download before starting another |

The page footer always says "30s map cache", even if you change that setting.

## Using the map

The buttons zoom from 50% to 400%, and the last one fits the map to the view. Drag to pan, pinch to zoom, or use Ctrl/Cmd + wheel. With the map focused, `+`, `-`, and the arrow keys work, and `0` or Home resets the view.

**Silver view** is a CSS filter. Click it to switch to the original colors.

## Dark mode

The moon/sun button in the top bar switches between light and dark. The first time you open the page it follows your system setting. After you use the button, your choice is saved in that browser's local storage and the system setting is ignored. Clearing the site's data resets it. Silver view has a dark variant; Original colors looks the same in both themes.

## Security

There is no dashboard login. Anyone who can reach the page can control the vacuum and view the floor map. Keep it bound to `127.0.0.1`, or put it behind something that handles authentication. Don't expose it directly to the internet.

State-changing requests require a custom header and reject a mismatched origin, which stops ordinary cross-site requests. This doesn't replace a login: the app has no hostname allowlist and doesn't defend against DNS rebinding.

Behind an HTTPS proxy, Uvicorn has to trust the proxy's forwarded headers or sign-in and the control buttons will return 403. A proxy on the same machine usually works as is. For another machine, set its address:

```bash
uvicorn app:app --host YOUR_LISTEN_IP --port 8000 --proxy-headers --forwarded-allow-ips PROXY_IP
```

Roborock credentials stay on the server. `~/.roborock` contains your session, so don't commit or share it. If a CLI call times out while it is rewriting that file, the dashboard restores the copy it took before the call.

## Limitations

Run one server process. Device selection, pending sign-ins, locks, and retry timers are kept in memory, so multiple workers or replicas won't coordinate with each other.

Each request starts the CLI, and calls run one at a time. A command can take several seconds, or longer if a map download is ahead of it.

The vacuum and home names on the page come from the device list cached in `~/.roborock`, which this app never refreshes, so a rename made in the Roborock app may not show up. Before a device is selected the page shows generic names. State names come from a short built-in table and may not match every model; unknown codes appear as `State N`.

The latest map is kept in a private temporary folder that is created at startup and deleted on exit, so the first page load after a restart waits for a download. Signing in with a different account discards it.

## Troubleshooting

**Not authorized / MQTT 135:** Roborock's cloud rejected the connection, either because of throttling or because the login needs renewing. The app waits five minutes before downloading the map again. Signing in through the dashboard clears that wait; signing in from a terminal doesn't. Because this error can't be told apart from throttling, the account status in the top right doesn't change to "Not logged in"; the message under the map shows it instead.

**Old map:** failed downloads keep the previous image and retry after 60 to 300 seconds. The line under the map shows the error.

**Dashboard server is unreachable:** check that Uvicorn is running and that you opened the page through its URL rather than as a file.

**403 when pressing a button:** reload the page if it was open during an update. If you use an HTTPS proxy, check the forwarded header settings above.

**Missing packages after a Python upgrade:** recreate the virtual environment and reinstall the requirements.

## Tests

With the virtual environment active:

```bash
python -m unittest
```

The tests mock the Roborock service and don't contact a vacuum. Some print expected map or CLI failures even when they pass.

## License

[Apache License 2.0](LICENSE). python-roborock is also Apache-2.0 and is installed as a dependency.

This is an unofficial project and isn't affiliated with Roborock or the python-roborock maintainers.
