# window.py
#
# Copyright 2021 Stefano Vazzoler
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

import queue
import threading
from gi.repository import Gtk, GLib
from .scanner import resolve_target, scan_init, validate_port_range


@Gtk.Template(resource_path="/com/stefanovazzoler/portscanner/window.ui")
class PortscannerWindow(Gtk.ApplicationWindow):
    __gtype_name__ = "PortscannerWindow"

    btn_scan = Gtk.Template.Child()
    scan_label = Gtk.Template.Child()
    target_input = Gtk.Template.Child()
    tcp_treeview = Gtk.Template.Child()
    udp_treeview = Gtk.Template.Child()
    check_filter_open = Gtk.Template.Child()
    check_active_probing = Gtk.Template.Child()
    spinbutton_min = Gtk.Template.Child()
    spinbutton_max = Gtk.Template.Child()
    check_fast_scan = Gtk.Template.Child()
    progressbar = Gtk.Template.Child()
    warning_window = Gtk.Template.Child()

    def __init__(self, **kwargs):
        super().__init__(**kwargs)

        self.scanning = False
        self.aborting = False
        self._destroyed = False
        self._session = None
        self._timer_id = None
        self._cancel_event = None

        self.warning_window.set_transient_for(self)
        self.warning_window.set_modal(True)
        self.warning_window.connect("response", self._on_warning_response)
        self.connect("destroy", self._on_destroy)

        # Add ListStore + Filter
        self.tcp_liststore = Gtk.ListStore(int, str, str, str)
        self.tcp_filter = self.tcp_liststore.filter_new()
        self.tcp_filter.set_visible_func(self.filter_fn)
        self.tcp_treeview.set_model(self.tcp_filter)
        self.tcp_treeview.set_enable_search(True)
        port_text = Gtk.TreeViewColumn("Port", Gtk.CellRendererText(), text=0)
        self.tcp_treeview.append_column(port_text)
        status = Gtk.TreeViewColumn("Status", Gtk.CellRendererText(), text=1)
        self.tcp_treeview.append_column(status)
        services = Gtk.TreeViewColumn("Services", Gtk.CellRendererText(), text=2)
        self.tcp_treeview.append_column(services)
        message = Gtk.TreeViewColumn("Message", Gtk.CellRendererText(), text=3)
        self.tcp_treeview.append_column(message)
        self.tcp_treeview.set_search_column(0)

        self.udp_liststore = Gtk.ListStore(int, str, str, str)
        self.udp_filter = self.udp_liststore.filter_new()
        self.udp_filter.set_visible_func(self.filter_fn)
        self.udp_treeview.set_model(self.udp_filter)
        self.udp_treeview.set_enable_search(True)
        port_text = Gtk.TreeViewColumn("Port", Gtk.CellRendererText(), text=0)
        self.udp_treeview.append_column(port_text)
        status = Gtk.TreeViewColumn("Status", Gtk.CellRendererText(), text=1)
        self.udp_treeview.append_column(status)
        services = Gtk.TreeViewColumn("Services", Gtk.CellRendererText(), text=2)
        self.udp_treeview.append_column(services)
        message = Gtk.TreeViewColumn("Message", Gtk.CellRendererText(), text=3)
        self.udp_treeview.append_column(message)
        self.udp_treeview.set_search_column(0)

    def _on_destroy(self, widget):
        self._destroyed = True
        self.aborting = True
        if self._cancel_event is not None:
            self._cancel_event.set()
        if self._session is not None:
            self._session.cancel()
            self._session = None
        if self._timer_id is not None:
            GLib.source_remove(self._timer_id)
            self._timer_id = None

    def ctrl_active(self, toggle):
        if toggle:
            self.btn_scan.set_sensitive(toggle)
            self.btn_scan.set_label("_Scan")
            self.btn_scan.set_tooltip_text("Start scanning")
        else:
            self.btn_scan.set_label("_Abort")
            self.btn_scan.set_tooltip_text("Request Abort")
        self.target_input.set_editable(toggle)
        self.target_input.set_sensitive(toggle)
        self.spinbutton_min.set_editable(toggle)
        self.spinbutton_min.set_sensitive(toggle)
        self.spinbutton_max.set_editable(toggle)
        self.spinbutton_max.set_sensitive(toggle)
        self.check_fast_scan.set_sensitive(toggle)
        self.check_active_probing.set_sensitive(toggle)

    @Gtk.Template.Callback("toggle_filter")
    def toggle_filter(self, widget):
        self.tcp_filter.refilter()
        self.udp_filter.refilter()

    @Gtk.Template.Callback("update_scan")
    def update_scan(self, widget):
        self.scan_label.set_text(f"Scan {self.target_input.get_text()}")

    def filter_fn(self, model, tree_iter, data):
        if self.check_filter_open.get_active():
            return model[tree_iter][1] == "Open"
        return True

    def _reset_scan_state(self, status_text="Ready", fraction=None):
        if self._destroyed:
            return
        if fraction is not None:
            self.progressbar.set_fraction(fraction)
        self.progressbar.set_text(status_text)
        self.scanning = False
        self.aborting = False
        self._session = None
        self._cancel_event = None
        self._timer_id = None
        self.ctrl_active(True)

    def scan(self):
        target = self.target_input.get_text().strip()
        port_start = self.spinbutton_min.get_value_as_int()
        port_end = self.spinbutton_max.get_value_as_int()
        fast_scan = self.check_fast_scan.get_active()
        active_probing = self.check_active_probing.get_active()

        if not target:
            self.progressbar.set_text("Please enter a target host")
            self.ctrl_active(True)
            return
        try:
            validate_port_range(port_start, port_end)
        except ValueError as err:
            self.progressbar.set_text(str(err))
            self.ctrl_active(True)
            return

        self.scanning = True
        self.aborting = False
        self.ctrl_active(False)
        self.tcp_liststore.clear()
        self.udp_liststore.clear()
        self.progressbar.set_text(f"Resolving {target}...")
        self.progressbar.set_fraction(0)

        cancel_event = threading.Event()
        self._cancel_event = cancel_event

        def resolve_worker():
            try:
                target_ip = resolve_target(target)
                error = None
            except (OSError, ValueError) as err:
                target_ip = None
                error = err
            GLib.idle_add(
                self._on_resolve_complete,
                target,
                target_ip,
                error,
                port_start,
                port_end,
                fast_scan,
                active_probing,
                cancel_event,
            )

        threading.Thread(target=resolve_worker, name="dns-resolve", daemon=True).start()

    def _on_resolve_complete(
        self,
        target,
        target_ip,
        error,
        port_start,
        port_end,
        fast_scan,
        active_probing,
        cancel_event,
    ):
        if self._destroyed:
            return False
        if cancel_event is not self._cancel_event:
            return False
        if self.aborting or cancel_event.is_set():
            self._reset_scan_state("Ready", fraction=0)
            return False
        if error is not None:
            self._reset_scan_state(f"Error resolving IP for {target}", fraction=0)
            return False

        print(f'Resolved target to "{target_ip}"')
        self._start_scan_session(
            target_ip, port_start, port_end, fast_scan, active_probing
        )
        return False

    def _start_scan_session(
        self, target_ip, port_start, port_end, fast_scan, active_probing
    ):
        ui_timer = 120
        live_update = True
        total = port_end - port_start + 1
        if total >= 1000:
            ui_timer = 320
        if total >= 5000:
            ui_timer = 1200
        if total >= 9000:
            ui_timer = 1200
            live_update = False
        if total >= 20000:
            ui_timer = 3200
            live_update = False

        results = {}
        self.progressbar.set_text("Scanning...")
        session = scan_init(target_ip, port_start, port_end, fast_scan, active_probing)
        self._session = session

        tcp_iters = {}
        udp_iters = {}
        for port in range(port_start, port_end + 1):
            tcp_iters[port] = self.tcp_liststore.append([port, "Scanning", "", ""])
            udp_iters[port] = self.udp_liststore.append([port, "Scanning", "", ""])

        def update_rows(items):
            for port, data in items:
                tcp_iter = tcp_iters.get(port)
                if tcp_iter is not None:
                    self.tcp_liststore.set(
                        tcp_iter,
                        1,
                        data.tcp_status(),
                        2,
                        data.tcp_info(),
                        3,
                        data.tcp_msg,
                    )
                udp_iter = udp_iters.get(port)
                if udp_iter is not None:
                    self.udp_liststore.set(
                        udp_iter,
                        1,
                        data.udp_status(),
                        2,
                        data.udp_info(),
                        3,
                        data.udp_msg,
                    )

        def callback():
            if self._destroyed:
                return False

            new_data = []
            while True:
                try:
                    new_data.append(session.done_queue.get_nowait())
                except queue.Empty:
                    break

            for port, data in new_data:
                results[port] = data

            if self.aborting:
                session.cancel()
                if live_update:
                    update_rows(new_data)
                else:
                    update_rows(results.items())
                self._reset_scan_state("Ready", fraction=len(results) / total)
                return False

            completed = len(results)
            active = total - completed
            if live_update:
                if new_data:
                    update_rows(new_data)
            elif active == 0:
                update_rows(results.items())

            self.progressbar.set_fraction(completed / total)
            if active == 0:
                session.shutdown(wait=False)
                self._reset_scan_state("Ready")
                return False

            self.progressbar.set_text(
                f"Scanned {completed} ports out of {total} ({session.workers_count} workers)"
            )
            return True

        self._timer_id = GLib.timeout_add(ui_timer, callback)

    @Gtk.Template.Callback("run_scan")
    def run_scan(self, widget):
        if self.scanning:
            self.btn_scan.set_sensitive(False)
            self.progressbar.set_text("Aborting...")
            self.aborting = True
            if self._cancel_event is not None:
                self._cancel_event.set()
            if self._session is not None:
                self._session.cancel()
            return

        target = self.target_input.get_text().strip()
        if not target:
            self.progressbar.set_text("Please enter a target host")
            return

        port_start = self.spinbutton_min.get_value_as_int()
        port_end = self.spinbutton_max.get_value_as_int()
        fast_scan = self.check_fast_scan.get_active()
        try:
            validate_port_range(port_start, port_end)
        except ValueError as err:
            self.progressbar.set_text(str(err))
            return

        if (port_start + 8000) < port_end and fast_scan:
            self.btn_scan.set_sensitive(False)
            self.ctrl_active(False)
            self.warning_window.present()
        else:
            self.scan()

    def _dismiss_warning(self):
        self.warning_window.hide()
        self.ctrl_active(True)

    def _on_warning_response(self, widget, response_id):
        if response_id == Gtk.ResponseType.DELETE_EVENT:
            self._dismiss_warning()

    @Gtk.Template.Callback("on_warning_delete")
    def on_warning_delete(self, widget, event):
        self._dismiss_warning()
        return True

    @Gtk.Template.Callback("cancel_btn")
    def cancel_btn(self, widget):
        self._dismiss_warning()

    @Gtk.Template.Callback("continue_btn")
    def continue_btn(self, widget):
        self.warning_window.hide()
        self.btn_scan.set_sensitive(True)
        self.scan()
