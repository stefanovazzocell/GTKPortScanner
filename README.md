# GTKPortScanner

A lightweight GTK 3 desktop GUI port scanner for scanning TCP and UDP port ranges on local or remote hosts.

## Features

- **TCP and UDP Scanning:** Scan configurable port ranges (`1`-`65535`) with concurrent worker threads.
- **Fast Scan Mode:** Higher concurrency and shorter socket timeouts for rapid scans.
- **Active Probing:** Optional UDP scanning and TCP banner grabbing / HTTP probing with basic service detection (SSH, FTP, HTTP) alongside IANA port-to-service lookups.
- **Open-Port Filtering:** Toggle visibility to show only open ports.
- **Responsive UI:** Asynchronous DNS resolution (`socket.getaddrinfo`) and cancellable background scanning.

## Requirements

- Python 3.9+
- PyGObject (`Gtk 3.0`)
- Meson (`>= 0.55.0`) and Ninja
- `gettext` and GLib/GTK development utilities (`glib-compile-resources`, `glib-compile-schemas`)

## Building and Installing

### With Meson

```bash
meson setup _build
ninja -C _build
meson test -C _build
sudo ninja -C _build install
```

### With Flatpak

```bash
flatpak-builder --user --install --force-clean build-dir com.stefanovazzoler.portscanner.json
flatpak run com.stefanovazzoler.portscanner
```

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

Licensed under the [GNU General Public License v3.0 or later](COPYING).
