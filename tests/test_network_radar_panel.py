import tkinter as tk
import pytest

from types import SimpleNamespace
from unittest.mock import Mock
from python.network_radar.radar_panel import RadarPanel
from python.network_radar.radar_view import RadarNode, RadarView


@pytest.fixture
def panel():
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("Tk display unavailable")

    try:
        root.geometry("520x420")
        widget = RadarPanel(root, on_trust_action=Mock())
        widget.pack(fill=tk.BOTH, expand=True)
        root.update()
        yield widget
    finally:
        root.destroy()


def test_offline_panel(panel):
    assert panel._node_items == {}
    assert "OFFLINE" in panel.status_label.cget("text")


def test_render_devices(panel):
    view = RadarView((
        RadarNode("192.0.2.1", "eth0", True),
        RadarNode("192.0.2.2", "eth0"),
    ))
    panel.set_view(view, "READY")

    assert len(panel._node_items) == 2
    assert "VISIBLE: 2" in panel.status_label.cget("text")


def test_select_and_clear_device(panel):
    node = RadarNode("192.0.2.1", "eth0", True)
    panel.set_view(RadarView((node,)), "READY")

    item = next(iter(panel._node_items))
    x1, y1, x2, y2 = panel.canvas.coords(item)

    panel.select_node(SimpleNamespace(
        x=(x1+x2)/2,
        y=(y1+y2)/2,
    ))

    assert node.ip in panel.details.cget("text")

    panel.set_view(None, "OFFLINE")

    assert panel._selected is None
    assert panel._node_items == {}
    assert node.ip not in panel.details.cget("text")


def test_omitted_devices(panel):
    panel.set_view(RadarView((), 12), "READY")
    assert "+12" in panel.status_label.cget("text")
    assert panel._node_items == {}


def test_compact_panel_details_visible(panel):
    panel.master.geometry("520x180")
    panel.master.update()

    assert panel.details.winfo_ismapped()

    assert (
        panel.details.winfo_y()
        + panel.details.winfo_height()
        <= panel.winfo_height()
    )

    assert panel.canvas.winfo_height() > 20


def test_sweep_movement(panel):
    panel.set_view(RadarView(()), "READY")

    line = panel._sweep_line
    assert line is not None

    panel.advance_sweep(now=0.0)
    before = panel.canvas.coords(line)

    panel.advance_sweep(now=2.0)
    after = panel.canvas.coords(line)

    assert before != after
    assert panel._sweep_line == line


def test_sweep_stops_offline(panel):
    panel.set_view(RadarView(()), "READY")
    assert panel._sweep_line is not None

    panel.set_view(None, "OFFLINE")

    assert panel._sweep_line is None
    assert panel._sweep_arc is None
    panel.advance_sweep(now=2.0)


def test_hidden_panel_does_not_animate(panel):
    panel.set_view(RadarView(()), "READY")
    panel.advance_sweep(now=0.0)

    panel.pack_forget()
    panel.master.update()

    before = panel.canvas.coords(panel._sweep_line)
    panel.advance_sweep(now=2.0)

    assert panel.canvas.coords(panel._sweep_line) == before


def test_degraded_sweep_color(panel):
    panel.set_view(RadarView(()), "DEGRADED")

    assert panel.canvas.itemcget(
        panel._sweep_line, "fill"
    ) == "#fb923c"


def test_medium_alert_marker(panel):
    node = RadarNode(
        "192.0.2.1", "eth0", True,
        "gateway_mac_changed", "MEDIUM",
    )

    panel.set_view(RadarView((node,)), "READY")

    item = next(iter(panel._node_items))

    assert panel.canvas.itemcget(
        item, "fill"
    ) == "#fbbf24"

    assert "MARKED: 1" in panel.status_label.cget("text")


@pytest.mark.parametrize("level", ["HIGH", "CRITICAL"])
def test_high_alert_marker(panel, level):
    node = RadarNode(
        "192.0.2.1", "eth0", False,
        "mac_changed", level,
    )

    panel.set_view(RadarView((node,)), "READY")

    item = next(iter(panel._node_items))

    assert panel.canvas.itemcget(
        item, "fill"
    ) == "#f87171"


def test_selection_survives_alert_updates(panel):
    node = RadarNode("192.0.2.1", "eth0", True)
    panel.set_view(RadarView((node,)), "READY")

    item = next(iter(panel._node_items))
    x1, y1, x2, y2 = panel.canvas.coords(item)

    panel.select_node(SimpleNamespace(
        x=(x1+x2)/2,
        y=(y1+y2)/2,
    ))

    marked = RadarNode(
        node.ip, node.interface, True,
        "gateway_mac_changed", "MEDIUM",
    )

    panel.set_view(RadarView((marked,)), "READY")

    assert panel._selected == marked
    assert "MEDIUM" in panel.details.cget("text")

    panel.set_view(RadarView((node,)), "READY")

    assert panel._selected == node
    assert "MEDIUM" not in panel.details.cget("text")


def test_approved_marker(panel):
    node = RadarNode(
        "192.0.2.1", "eth0", is_approved=True
    )
    panel.set_view(RadarView((node,)), "READY")

    item = next(iter(panel._node_items))
    assert panel.canvas.itemcget(item, "fill") == "#34d399"


@pytest.mark.parametrize("level, color", [
    ("MEDIUM", "#fbbf24"),
    ("HIGH", "#f87171"),
    ("CRITICAL", "#f87171"),
])
def test_alert_overrides_approval(panel, level, color):
    node = RadarNode(
        "192.0.2.1", "eth0",
        alert_kind="mac_changed",
        alert_level=level,
        is_approved=True,
    )
    panel.set_view(RadarView((node,)), "READY")

    item = next(iter(panel._node_items))
    assert panel.canvas.itemcget(item, "fill") == color


def test_selection_updates_trust(panel):
    node = RadarNode(
        "192.0.2.1", "eth0", is_approved=True
    )
    panel.set_view(RadarView((node,)), "READY")

    item = next(iter(panel._node_items))
    x1, y1, x2, y2 = panel.canvas.coords(item)

    panel.select_node(SimpleNamespace(
        x=(x1+x2)/2, y=(y1+y2)/2
    ))

    assert " | APPROVED" in panel.details.cget("text")

    panel.set_view(RadarView((
        RadarNode(node.ip, node.interface),
    )), "READY")

    assert " | UNAPPROVED" in panel.details.cget("text")


def select_first_device(panel):
    item = next(iter(panel._node_items))
    x1, y1, x2, y2 = panel.canvas.coords(item)
    panel.select_node(SimpleNamespace(
        x=(x1+x2)/2, y=(y1+y2)/2
    ))


def test_trust_button_actions(panel):
    node = RadarNode("192.0.2.1", "eth0", trust_revision=1)
    panel.set_view(RadarView((node,)), "READY")
    select_first_device(panel)

    assert str(panel.approve_button.cget("state")) == "normal"
    assert panel.approve_button.cget("bg") == "#14532d"
    assert panel.revoke_button.cget("bg") == "#334155"

    assert str(panel.revoke_button.cget("state")) == "disabled"

    panel.approve_button.invoke()
    panel._on_trust_action.assert_called_once_with("approve", node)

    approved = RadarNode(
        node.ip, node.interface,
        is_approved=True, trust_revision=1
    )

    panel.set_view(RadarView((approved,)), "READY")
    assert str(panel.revoke_button.cget("state")) == "normal"
    assert panel.revoke_button.cget("bg") == "#7f1d1d"
    assert panel.approve_button.cget("bg") == "#334155"


    panel.revoke_button.invoke()
    panel._on_trust_action.assert_called_with("revoke", approved)


def test_identity_change_clears_selection(panel):
    node = RadarNode("192.0.2.1", "eth0", trust_revision=1)
    panel.set_view(RadarView((node,)), "READY")
    select_first_device(panel)

    changed = RadarNode(node.ip, node.interface, trust_revision=2)
    panel.set_view(RadarView((changed,)), "READY")

    assert panel._selected is None
    assert str(panel.approve_button.cget("state")) == "disabled"


@pytest.mark.parametrize("revision, level", [
    (None, None),
    (1, "HIGH"),
])
def test_unsafe_approval_button_disabled(panel, revision, level):
    node = RadarNode(
        "192.0.2.1", "eth0",
        alert_level=level, trust_revision=revision
    )
    panel.set_view(RadarView((node,)), "READY")
    select_first_device(panel)

    assert str(panel.approve_button.cget("state")) == "disabled"
    panel.approve_button.invoke()
    panel._on_trust_action.assert_not_called()


from dataclasses import replace
from python.network_radar.device_intelligence import DeviceProfile


def test_device_info_window(panel):
    profile = DeviceProfile(
        identity_state="OBSERVED",
        mac="88:28:7d:00:00:01",
        vendor="Example Vendor",
        first_observed=10.0,
        last_observed=20.0,
        reachability="REACHABLE",
    )

    node = RadarNode(
        "192.0.2.1", "eth0",
        trust_revision=1,
        profile=profile,
    )

    panel.set_view(RadarView((node,)), "READY")
    select_first_device(panel)

    panel.info_button.invoke()

    text = panel._info_label.cget("text")

    assert "Example Vendor" in text
    assert profile.mac in text
    assert "Device type: UNKNOWN" in text
    assert "Memory: Unavailable" in text
    assert len(text.splitlines()) == 13
    assert "Reachability: REACHABLE" in text.splitlines()
    assert "OUI vendor: Example Vendor" in text.splitlines()
    assert "Device type: UNKNOWN" in text.splitlines()

    assert profile.mac not in repr(node)


def test_device_info_updates_and_closes(panel):
    node = RadarNode(
        "192.0.2.1", "eth0",
        trust_revision=1,
        profile=DeviceProfile(vendor="Example Vendor"),
    )

    panel.set_view(RadarView((node,)), "READY")
    select_first_device(panel)
    panel.info_button.invoke()

    approved = replace(node, is_approved=True)
    panel.set_view(RadarView((approved,)), "READY")

    assert "Trust: APPROVED" in panel._info_label.cget("text")

    changed = replace(node, trust_revision=2)
    panel.set_view(RadarView((changed,)), "READY")

    assert panel._info_window is None
    assert panel._selected is None


def test_offline_closes_device_info(panel):
    node = RadarNode("192.0.2.1", "eth0", trust_revision=1)
    panel.set_view(RadarView((node,)), "READY")
    select_first_device(panel)
    panel.info_button.invoke()

    panel.set_view(None, "OFFLINE")

    assert panel._info_window is None
    assert str(panel.info_button.cget("state")) == "disabled"


def memory_test_node(**kwargs):
    node = RadarNode(
        "192.0.2.1",
        "eth0",
        trust_revision=1,
        profile=DeviceProfile(
            identity_state="OBSERVED",
            mac="02:00:00:00:00:01",
        ),
    )
    return replace(node, **kwargs)


def test_memory_button_actions(panel):
    node = memory_test_node()

    panel.set_view(RadarView(
        (node,), known_memory_available=True
    ), "READY")

    select_first_device(panel)

    assert str(
        panel.remember_button.cget("state")
    ) == "normal"

    assert str(
        panel.forget_button.cget("state")
    ) == "disabled"

    panel.remember_button.invoke()

    panel._on_trust_action.assert_called_once_with(
        "remember", node
    )

    known = replace(node, is_known=True)

    panel.set_view(RadarView(
        (known,), known_memory_available=True
    ), "READY")

    assert " | KNOWN" in panel.details.cget("text")

    assert str(
        panel.remember_button.cget("state")
    ) == "disabled"

    assert str(
        panel.forget_button.cget("state")
    ) == "normal"

    panel.forget_button.invoke()

    panel._on_trust_action.assert_called_with(
        "forget", known
    )


@pytest.mark.parametrize("status, available, changes", [
    ("DEGRADED", True, {}),
    ("READY", False, {}),
    ("READY", True, {"alert_level": "HIGH"}),
    ("READY", True, {"trust_revision": None}),
    ("READY", True, {"profile": None}),
    ("READY", True, {
        "profile": DeviceProfile(
            identity_state="CONFLICT",
        ),
    }),
])
def test_unsafe_remember_disabled(
    panel, status, available, changes,
):
    node = memory_test_node(**changes)

    panel.set_view(RadarView(
        (node,), known_memory_available=available
    ), status)

    select_first_device(panel)

    assert str(
        panel.remember_button.cget("state")
    ) == "disabled"

    panel.remember_button.invoke()
    panel._on_trust_action.assert_not_called()


@pytest.mark.parametrize("level, approved, color", [
    (None, False, "#a78bfa"),
    (None, True, "#34d399"),
    ("MEDIUM", False, "#fbbf24"),
    ("HIGH", True, "#f87171"),
    ("CRITICAL", False, "#f87171"),
])
def test_known_marker_priority(
    panel, level, approved, color,
):
    node = memory_test_node(
        is_known=True,
        is_approved=approved,
        alert_level=level,
    )

    panel.set_view(RadarView(
        (node,), known_memory_available=True
    ), "READY")

    item = next(iter(panel._node_items))

    assert panel.canvas.itemcget(
        item, "fill"
    ) == color


def test_known_device_information(panel):
    node = memory_test_node(is_known=True)

    panel.set_view(RadarView(
        (node,), known_memory_available=True
    ), "READY")

    select_first_device(panel)
    panel.info_button.invoke()

    text = panel._info_label.cget("text")

    assert "Memory: KNOWN" in text
    assert "Trust: UNAPPROVED" in text


def test_memory_unavailable_disables_forget(panel):
    node = memory_test_node(is_known=True)

    panel.set_view(RadarView(
        (node,), known_memory_available=False
    ), "READY")

    select_first_device(panel)

    assert str(
        panel.forget_button.cget("state")
    ) == "disabled"


def test_memory_buttons_fit_compact_panel(panel):
    panel.master.geometry("520x180")
    panel.master.update()

    for button in (
        panel.remember_button,
        panel.forget_button,
    ):
        assert button.winfo_ismapped()

        assert (
            button.winfo_rootx()
            + button.winfo_width()
            <= panel.winfo_rootx()
            + panel.winfo_width()
        )


def test_persistent_conflict_marker(panel):
    node = RadarNode(
        "192.0.2.1",
        "eth0",
        identity_conflict=True,
    )

    panel.set_view(RadarView((node,)), "READY")

    item = next(iter(panel._node_items))

    assert panel.canvas.itemcget(
        item, "fill"
    ) == "#fbbf24"

    assert "MARKED: 1" in panel.status_label.cget("text")

    select_first_device(panel)

    assert "IDENTITY CONFLICT" in panel.details.cget("text")

    panel.show_device_info()

    info = panel._info_label.cget("text")

    assert "Identity: CONFLICT" in info
    assert "conflict persists" in info

    resolved = RadarNode(node.ip, node.interface)

    panel.set_view(RadarView((resolved,)), "READY")

    item = next(iter(panel._node_items))

    assert panel.canvas.itemcget(
        item, "fill"
    ) == "#94a3b8"

    assert "MARKED:" not in panel.status_label.cget("text")
    assert "IDENTITY CONFLICT" not in panel.details.cget("text")


def test_high_alert_overrides_persistent_conflict(panel):
    node = RadarNode(
        "192.0.2.1",
        "eth0",
        alert_kind="mac_changed",
        alert_level="HIGH",
        identity_conflict=True,
    )

    panel.set_view(RadarView((node,)), "READY")

    item = next(iter(panel._node_items))

    assert panel.canvas.itemcget(
        item, "fill"
    ) == "#f87171"


def test_persistent_conflict_blocks_trust_actions(panel):
    from python.network_radar.device_intelligence import DeviceProfile

    node = RadarNode(
        "192.0.2.1",
        "eth0",
        trust_revision=1,
        profile=DeviceProfile(
            identity_state="OBSERVED",
            mac="aa:bb:cc:dd:ee:01",
        ),
        identity_conflict=True,
    )

    panel.set_view(
        RadarView(
            (node,),
            known_memory_available=True,
        ),
        "READY",
    )

    select_first_device(panel)

    assert not panel.can_trust_action("approve")
    assert not panel.can_trust_action("remember")

    panel.request_trust_action("approve")
    panel.request_trust_action("remember")

    panel._on_trust_action.assert_not_called()
