#!/usr/bin/env python3
"""Lab DNSViz web UI: live HTML graphs from the fake-root chain.

Each request probes authoritative servers starting at the lab root and
graphs with the bootstrap lab KSK. Nothing is stored.
"""

from __future__ import annotations

import html
import json
import os
import re
import subprocess
import tempfile
import threading
from collections import OrderedDict
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

LISTEN = os.environ.get("DNSVIZ_LISTEN", "0.0.0.0:8080")
TRUST_FILE = Path(os.environ.get("DNSVIZ_TRUST_FILE", "/trust/root.dnskey"))
ROOT_NS = os.environ.get("DNSVIZ_ROOT_NS", "ns.root.lab.=10.66.0.11")
SHARE_PATH = Path(os.environ.get("DNSVIZ_SHARE_PATH", "/usr/local/share/dnsviz"))
PROBE_TIMEOUT = int(os.environ.get("DNSVIZ_PROBE_TIMEOUT", "90"))
GRAPH_TIMEOUT = int(os.environ.get("DNSVIZ_GRAPH_TIMEOUT", "60"))
SEEDS_DIR = Path(os.environ.get("DNSVIZ_SEEDS_DIR", "/lab/seeds"))
PRIMARY_NAMED = Path(os.environ.get("DNSVIZ_PRIMARY_NAMED", "/lab/primary.named.conf"))
CUSTOM_ZONE = "__custom__"
NAMED_ZONE_RE = re.compile(r'^\s*zone\s+"([^"]+)"', re.M)

NAME_RE = re.compile(
    r"^(?:\.|(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.)*"
    r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.?)$"
)
HEAD_RE = re.compile(r"<head>(.*)</head>", re.S | re.I)
READY_RE = re.compile(
    r"\$\(document\)\.ready\(function\(\) \{\s*"
    r"var image = new AuthGraph\('fig'\);\s*"
    r"image\.draw\(\);\s*"
    r"\}\);",
    re.S,
)
READY_NEW = """$(document).ready(function() {
				var panelWidth = $('#diagram-region').width() || 800;
				var image = new AuthGraph('auth_graph', parseInt(panelWidth * 0.99), 1.4);
				image.draw();
				$('#notices-region h5').click(function() {
					var tog = $(this);
					$(this).next().slideToggle({
						duration: 'slow',
						complete: function() {
							if (tog.hasClass('notice-state-active')) {
								tog.removeClass('notice-state-active').addClass('notice-state-default');
							} else {
								tog.removeClass('notice-state-default').addClass('notice-state-active');
							}
						}
					});
				});
				$('#notices-region h5').addClass('notice-state-default');
				$('#notices-region h5').next().hide();
			});"""

RRSET_RE = re.compile(r"^RRset-(\d+)\|([^|]+)\|([^|]+)$")
DNSKEY_RE = re.compile(r"^DNSKEY-\d+\|([^|]+)\|(\d+)\|(\d+)$")
DS_RE = re.compile(r"^(DS|DLV)-\d+\|([^|]+)\|(\d+)\|(\d+)(?:\|.*)?$")
NSEC_RE = re.compile(r"^(NSEC3?)-\d+\|([^|]+)\|([^|]+)$")
DEL_RE = re.compile(r"^del-([^|]+)\|([^|]+)$")

# One analysis at a time: probe talks to every lab NS for the name.
_ANALYZE_LOCK = threading.Lock()

PAGE_CSS = """
body { font-family: Verdana, Arial, Helvetica, sans-serif; margin: 0; color: #1a1a1a; background: #fff; }
a { color: #1C6BA6; }
.wrap { max-width: none; margin: 0; padding: 1rem 1.25rem 2rem; }
h1 { font-size: 1.5rem; margin: 0.2rem 0 0.4rem; }
.meta { color: #555; font-size: 0.9rem; margin-bottom: 0.8rem; }
form.again { margin: 0.6rem 0 1rem; }
form.again input[type=text], form.again select { width: 16rem; padding: 0.3rem 0.4rem; }
form.again button, .home button { padding: 0.3rem 0.8rem; }
.home select { width: 100%; font-size: 1.1rem; padding: 0.4rem 0.5rem; box-sizing: border-box; margin-bottom: 0.8rem; }
.hint { color: #444; font-size: 0.95rem; }
.err { background: #fdecea; border: 1px solid #f5c2c0; padding: 0.8rem; white-space: pre-wrap; }
#viz { margin-top: 0.8rem; background: #fff; border: 1px solid #999; }
#viz-headers { padding: 0.45rem 0.6rem; background: #ddd; font-weight: bold; overflow: hidden; }
#notices-header { float: left; width: 230px; }
#diagram-header { margin-left: 250px; }
#notices-region { float: left; width: 230px; padding: 0.5rem 0 1rem 10px; box-sizing: border-box; }
#diagram-region { margin-left: 250px; padding: 0.6rem 1rem 1.2rem; border-left: 1px solid #999; min-height: 28rem; }
#graph-hint { float: right; font-size: smaller; font-weight: normal; }
#notices-region h4 { margin: 0.8rem 0 0.35rem; font-size: 0.95rem; }
#notices-region h5 { font-size: 0.92rem; margin: 0.25rem 0; padding: 3px 7px 3px 19px; border-radius: 5px; border: 1px solid #fff; cursor: pointer; color: #000; }
#notices-region ul { margin: 0.2rem 0 0.4rem 1.1rem; padding: 0; }
#notices-region li { margin: 0.15rem 0; font-size: 0.85rem; }
#notices-region .secure h5 { background: #0a879a; color: #fff; }
#notices-region .secure div { background: #8ffeff; }
#notices-region .insecure h5 { background: #000; color: #fff; }
#notices-region .insecure div { background: #b7b7b7; }
#notices-region .bogus h5, #notices-region .errors h5 { background: #be1515; color: #fff; }
#notices-region .bogus div, #notices-region .errors div { background: #f17b7b; }
#notices-region .warnings h5 { background: #f4b800; }
#notices-region .warnings div { background: #fffa8f; }
#notices-region .non-existent h5, #notices-region .non_existent h5 { background: #909090; }
#notices-region .non-existent div, #notices-region .non_existent div { background: #d0d0d0; }
#notices-region .incomplete h5, #notices-region .lame h5 { background: #f4b800; }
#notices-region .incomplete div, #notices-region .lame div { background: #fffa8f; }
#notices-region h5.notice-state-default::before { content: "▸ "; }
#notices-region h5.notice-state-active::before { content: "▾ "; }
.legend { margin-top: 1rem; font-size: 0.88rem; }
.legend h4 { margin: 0 0 0.4rem; }
.legend-row { display: flex; align-items: center; gap: 0.5rem; margin: 0.25rem 0; }
.oval { width: 42px; height: 18px; border-radius: 50%; border: 2px solid #0a879a; display: inline-block; }
.oval.sep { background: #c8c8c8; }
.oval.revoke { border-width: 3px; border-color: #000; background: #fff; }
.oval.ta { box-shadow: 0 0 0 2px #fff, 0 0 0 4px #0a879a; }
.full-legend { margin-top: 0.6rem; font-size: 0.82rem; color: #333; }
.full-legend summary { cursor: pointer; color: #1C6BA6; }
.full-legend p { margin: 0.4rem 0; }
.home { max-width: 42rem; margin: 2rem auto; padding: 0 1rem; }
.home input[type=text] { width: 100%; font-size: 1.1rem; padding: 0.4rem 0.5rem; box-sizing: border-box; }
"""

FORM_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Lab DNSViz</title>
  <style>
    body { font-family: sans-serif; color: #1a1a1a; }
    label { display: block; margin-bottom: 0.4rem; }
    code { font-size: 0.9em; }
    """ + PAGE_CSS + """
  </style>
</head>
<body class="home">
  <h1>Lab DNSViz</h1>
  <p class="hint">Authoritative walk from the lab fake-root, trusted with the bootstrap root KSK. Each analysis is live; nothing is stored.</p>
  {error}
  <form method="post" action="/analyze">
    {picker}
    <button type="submit">Analyze</button>
  </form>
  <p class="hint">Pick a lab zone, or choose Custom and type a name such as <code>www.demo</code>.</p>
  {picker_js}
</body>
</html>
"""

PICKER_JS = """<script>
(function() {
  var zone = document.getElementById('zone');
  var name = document.getElementById('name');
  var custom = document.getElementById('custom-name');
  if (!zone || !name) return;
  function syncCustom(focus) {
    var isCustom = zone.value === '__custom__';
    if (custom) custom.hidden = !isCustom;
    if (isCustom && focus) name.focus();
  }
  zone.addEventListener('change', function() {
    if (zone.value && zone.value !== '__custom__') name.value = zone.value;
    syncCustom(true);
  });
  name.addEventListener('input', function() {
    var typed = name.value.trim();
    var match = false;
    for (var i = 0; i < zone.options.length; i++) {
      if (zone.options[i].value === typed) { zone.value = typed; match = true; break; }
    }
    if (!match) zone.value = '__custom__';
    syncCustom(false);
  });
  syncCustom(false);
})();
</script>"""

CDN_REWRITES = (
    ("https://code.jquery.com/jquery-1.11.3.min.js", "/static/dnsviz/js/jquery-1.11.3.min.js"),
    (
        "https://code.jquery.com/ui/1.11.4/jquery-ui.min.js",
        "/static/dnsviz/js/jquery-ui-1.11.4.custom.min.js",
    ),
    (
        "https://code.jquery.com/ui/1.11.4/themes/redmond/jquery-ui.css",
        "/static/dnsviz/css/jquery-ui-1.11.4.custom.min.css",
    ),
    (
        "https://cdnjs.cloudflare.com/ajax/libs/raphael/2.1.4/raphael-min.js",
        "/static/dnsviz/js/raphael-min.js",
    ),
)

STATIC_TYPES = {
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".png": "image/png",
    ".gif": "image/gif",
    ".svg": "image/svg+xml",
}


def normalize_name(raw: str) -> str:
    name = (raw or "").strip()
    if not name:
        raise ValueError("enter a domain name")
    if name != "." and not NAME_RE.match(name):
        raise ValueError("not a valid domain name")
    if len(name) > 253:
        raise ValueError("name is too long")
    return name


def display_name(name: str) -> str:
    if name == ".":
        return "."
    return name[:-1] if name.endswith(".") else name


def _zone_label(name: str) -> str | None:
    raw = (name or "").strip()
    if not raw or raw in {CUSTOM_ZONE, "custom"}:
        return None
    if raw == ".":
        return "."
    return display_name(raw)


def lab_zones() -> list[str]:
    names: set[str] = {"."}
    if SEEDS_DIR.is_dir():
        for path in SEEDS_DIR.glob("*.zone"):
            label = _zone_label(path.name[: -len(".zone")])
            if label:
                names.add(label)
    if PRIMARY_NAMED.is_file():
        text = PRIMARY_NAMED.read_text(encoding="utf-8", errors="replace")
        for match in NAMED_ZONE_RE.finditer(text):
            label = _zone_label(match.group(1))
            if label:
                names.add(label)
    rest = sorted((n for n in names if n != "."), key=str.lower)
    return ["."] + rest


def picker_html(current: str = "www.demo") -> str:
    shown = display_name(current) if current else "www.demo"
    zones = lab_zones()
    selected_zone = shown if shown in zones else CUSTOM_ZONE
    custom_selected = selected_zone == CUSTOM_ZONE
    options = [
        f'<option value="{CUSTOM_ZONE}"'
        + (" selected" if custom_selected else "")
        + ">Custom</option>"
    ]
    for zone in zones:
        sel = " selected" if zone == selected_zone else ""
        options.append(
            f'<option value="{html.escape(zone)}"{sel}>{html.escape(zone)}</option>'
        )
    custom_hidden = "" if custom_selected else " hidden"
    zone_focus = "" if custom_selected else " autofocus"
    name_focus = " autofocus" if custom_selected else ""
    return (
        '<label for="zone">Lab zone</label>'
        f'<select id="zone" name="zone"{zone_focus}>{"".join(options)}</select>'
        f'<div id="custom-name"{custom_hidden}>'
        '<label for="name">Custom name</label>'
        f'<input id="name" name="name" type="text" value="{html.escape(shown)}" '
        f'placeholder="www.demo"{name_focus}>'
        "</div>"
    )


def chosen_analyze_name(fields: dict[str, list[str]]) -> str:
    zone = (fields.get("zone") or [""])[0].strip()
    name = (fields.get("name") or [""])[0].strip()
    if zone and zone != CUSTOM_ZONE:
        return zone
    return name


def share_path() -> Path:
    env = os.environ.get("DNSVIZ_SHARE_PATH")
    if env:
        return Path(env)
    try:
        from dnsviz.config import DNSVIZ_SHARE_PATH as configured

        return Path(configured)
    except Exception:
        return SHARE_PATH


def rewrite_graph_html(page: str) -> str:
    share = str(share_path())
    page = page.replace("file://" + share, "/static/dnsviz")
    page = page.replace("file:///usr/share/dnsviz", "/static/dnsviz")
    page = page.replace("file:///usr/local/share/dnsviz", "/static/dnsviz")
    page = page.replace(share, "/static/dnsviz")
    page = page.replace("/usr/share/dnsviz", "/static/dnsviz")
    page = page.replace("/usr/local/share/dnsviz", "/static/dnsviz")
    for old, new in CDN_REWRITES:
        page = page.replace(old, new)
        page = page.replace(old.replace("https://", "http://"), new)
    return page


def extract_node_info(page: str) -> dict:
    marker = "var node_info = "
    start = page.find(marker)
    if start < 0:
        raise RuntimeError("graph HTML did not include node_info")
    obj, _ = json.JSONDecoder().raw_decode(page[start + len(marker) :])
    if not isinstance(obj, dict):
        raise RuntimeError("graph node_info was not an object")
    return obj


def _items(node_info: dict, key: str) -> list[dict]:
    val = node_info.get(key) or []
    if isinstance(val, dict):
        return [val]
    return [item for item in val if isinstance(item, dict)]


def _status_of(node_info: dict, key: str) -> str:
    items = _items(node_info, key)
    if not items:
        return "INDETERMINATE"
    return str(items[0].get("status") or "INDETERMINATE")


def _human_name(name: str) -> str:
    return "." if name in (".", "") else name.rstrip(".")


def node_label(key: str, node_info: dict | None = None) -> str | None:
    match = RRSET_RE.match(key)
    if match:
        ident, name, rdtype = match.groups()
        label = f"{_human_name(name)}/{rdtype}"
        if ident == "0":
            label += " (NXDOMAIN)"
        elif ident == "1":
            label += " (NODATA)"
        return label
    match = DNSKEY_RE.match(key)
    if match:
        name, alg, tag = match.groups()
        return f"{_human_name(name)}/DNSKEY (alg {alg}, id {tag})"
    match = DS_RE.match(key)
    if match:
        kind, name, alg, tag = match.groups()
        return f"{_human_name(name)}/{kind} (alg {alg}, id {tag})"
    match = NSEC_RE.match(key)
    if match:
        kind, name, rdtype = match.groups()
        return f"{kind} proving non-existence of {_human_name(name)}/{rdtype}"
    match = DEL_RE.match(key)
    if match:
        child, parent = match.groups()
        return f"{_human_name(parent)} to {_human_name(child)}"
    if node_info is not None:
        items = _items(node_info, key)
        if items:
            desc = str(items[0].get("description") or "").strip()
            if desc:
                return desc
    return None


def _bucket(status: str) -> str:
    status = (status or "").upper()
    if status in {"SECURE", "VALID"}:
        return "SECURE"
    if status in {"INSECURE", "INDETERMINATE"}:
        return "INSECURE"
    if status in {"BOGUS", "INVALID"}:
        return "BOGUS"
    if status in {"NON_EXISTENT", "NXDOMAIN", "NODATA"}:
        return "NON-EXISTENT"
    if status in {"INCOMPLETE"}:
        return "INCOMPLETE"
    if status in {"LAME"}:
        return "LAME"
    return status or "INDETERMINATE"


def _collect_messages(obj, label: str, notices: OrderedDict) -> None:
    if isinstance(obj, dict):
        for key, val in obj.items():
            if key in ("errors", "warnings") and isinstance(val, list):
                for entry in val:
                    if not isinstance(entry, dict):
                        continue
                    desc = str(entry.get("description") or "").strip()
                    extra = []
                    extra.extend(entry.get("servers") or [])
                    extra.extend(entry.get("query_options") or [])
                    if extra:
                        desc = f"{desc} ({', '.join(str(x) for x in extra)})"
                    notices["Notices"][key].append(f"{label}: {desc}" if desc else label)
            else:
                _collect_messages(val, label, notices)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            _collect_messages(item, label, notices)


def _ordered_status_map(raw: OrderedDict, order: tuple[str, ...]) -> OrderedDict:
    out: OrderedDict = OrderedDict()
    for status in order:
        if raw.get(status):
            out[status] = sorted(set(raw[status]))
    for status, labels in raw.items():
        if status not in out and labels:
            out[status] = sorted(set(labels))
    return out


def build_notices(node_info: dict) -> OrderedDict:
    notices: OrderedDict = OrderedDict(
        (
            ("RRset status", OrderedDict()),
            ("DNSKEY/DS/NSEC status", OrderedDict()),
            ("Delegation status", OrderedDict()),
            ("Notices", OrderedDict((("errors", []), ("warnings", [])))),
        )
    )
    for key in node_info:
        label = node_label(key, node_info)
        if label is None:
            continue
        status = _bucket(_status_of(node_info, key))
        if key.startswith("RRset-"):
            ident = key.split("|", 1)[0].split("-", 1)[1]
            if ident in {"2", "3"}:
                continue
            notices["RRset status"].setdefault(status, []).append(label)
        elif key.startswith(("DNSKEY-", "DS-", "DLV-")) or (
            key.startswith(("NSEC-", "NSEC3-")) and not key.startswith("NSEC3C-")
        ):
            notices["DNSKEY/DS/NSEC status"].setdefault(status, []).append(label)
        elif key.startswith("del-"):
            notices["Delegation status"].setdefault(status, []).append(label)

    for key in node_info:
        label = node_label(key, node_info) or key
        _collect_messages(node_info[key], label, notices)

    notices["RRset status"] = _ordered_status_map(
        notices["RRset status"],
        ("BOGUS", "ERROR", "WARNING", "INSECURE", "SECURE", "NON-EXISTENT"),
    )
    notices["DNSKEY/DS/NSEC status"] = _ordered_status_map(
        notices["DNSKEY/DS/NSEC status"],
        ("BOGUS", "INSECURE", "SECURE", "NON-EXISTENT"),
    )
    notices["Delegation status"] = _ordered_status_map(
        notices["Delegation status"],
        ("BOGUS", "LAME", "INCOMPLETE", "INSECURE", "SECURE"),
    )
    for kind in ("errors", "warnings"):
        notices["Notices"][kind] = sorted(set(notices["Notices"][kind]))
    if not notices["Notices"]["errors"]:
        del notices["Notices"]["errors"]
    if not notices["Notices"]["warnings"]:
        del notices["Notices"]["warnings"]
    return notices


def render_notices(notices: OrderedDict) -> str:
    parts: list[str] = []
    for cat, subcats in notices.items():
        if not subcats:
            continue
        parts.append(f"<h4>{html.escape(cat)}</h4>")
        for sub, items in subcats.items():
            if not items:
                continue
            css = sub.lower().replace("_", "-").replace(" ", "-")
            title = sub.replace("_", "-").replace("-", " ").title()
            lis = "".join(f"<li>{html.escape(item)}</li>" for item in items)
            parts.append(
                f'<div class="{html.escape(css)}">'
                f"<h5>{html.escape(title)} <span class=\"count\">({len(items)})</span></h5>"
                f"<div><ul>{lis}</ul></div></div>"
            )
    if not parts:
        return "<p class=\"hint\">No notices for this analysis.</p>"
    return "\n".join(parts)


def wrap_analysis_page(name: str, graph_page: str) -> str:
    graph_page = rewrite_graph_html(graph_page)
    node_info = extract_node_info(graph_page)
    notices_html = render_notices(build_notices(node_info))
    head_match = HEAD_RE.search(graph_page)
    if not head_match:
        raise RuntimeError("graph HTML did not include a head")
    head = head_match.group(1)
    if READY_RE.search(head):
        head = READY_RE.sub(READY_NEW, head, count=1)
    else:
        head = head.replace("new AuthGraph('fig')", "new AuthGraph('auth_graph')")
    shown = html.escape(display_name(name))
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>{shown} - Lab DNSViz</title>
  <style>{PAGE_CSS}</style>
  {head}
</head>
<body>
  <div class="wrap">
    <h1>{shown}</h1>
    <p class="meta">Live analysis from the lab fake-root · {html.escape(now)} · nothing is stored</p>
    <form class="again" method="post" action="/analyze">
      {picker_html(name)}
      <button type="submit">Analyze</button>
      <a href="/">New lookup</a>
    </form>
    {PICKER_JS}
    <div id="viz">
      <div id="viz-headers">
        <div id="notices-header">Notices</div>
        <div id="diagram-header">DNSSEC Authentication Chain
          <span id="graph-hint">Mouse over and click elements in the graph below to see more detail.</span>
        </div>
      </div>
      <div id="notices-region">
        {notices_html}
        <div class="legend" id="dnssec-legend">
          <h4>DNSKEY legend</h4>
          <div class="legend-row"><span class="oval sep"></span> SEP bit set</div>
          <div class="legend-row"><span class="oval revoke"></span> Revoke bit set</div>
          <div class="legend-row"><span class="oval ta"></span> Trust anchor</div>
          <details class="full-legend">
            <summary>Full legend</summary>
            <p>Zones are boxed clusters. A blue outline is secure, a red outline is bogus, and a black outline is insecure.</p>
            <p>Rounded rectangles are RRsets. Dashed lighter boxes are negative answers. Ellipses are DNSKEYs. DS records sit in the parent zone.</p>
            <p>Arrows from DNSKEY to an RRset are RRSIGs. A blue arrow is valid; red is invalid; purple is expired or premature; yellow is an unknown algorithm.</p>
            <p>Thick arrows between zones are delegations. Warning and error marks on a node or edge mean that element has notices you can open on the left or by clicking the graph.</p>
          </details>
        </div>
      </div>
      <div id="diagram-region">
        <div id="auth_graph"></div>
      </div>
      <div style="clear:both"></div>
    </div>
  </div>
</body>
</html>
"""


def run_analysis(name: str) -> str:
    if not TRUST_FILE.is_file():
        raise RuntimeError(
            f"missing trust anchor {TRUST_FILE} — run ./demo/scripts/00-bootstrap.sh"
        )
    with tempfile.TemporaryDirectory(prefix="dnsviz-") as tmp:
        probe_path = Path(tmp) / "probe.json"
        graph_path = Path(tmp) / "graph.html"
        probe = subprocess.run(
            [
                "dnsviz",
                "probe",
                "-4",
                "-A",
                "-a",
                ".",
                "-d",
                "0",
                "-x",
                f".:{ROOT_NS}",
                "-o",
                str(probe_path),
                name,
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=PROBE_TIMEOUT,
        )
        if probe.returncode != 0 or not probe_path.is_file():
            detail = (probe.stderr or probe.stdout or "probe failed").strip()
            raise RuntimeError(detail or f"dnsviz probe exited {probe.returncode}")
        graph = subprocess.run(
            [
                "dnsviz",
                "graph",
                "-Thtml",
                "-t",
                str(TRUST_FILE),
                "-P",
                "--multi-signer",
                "-r",
                str(probe_path),
                "-o",
                str(graph_path),
                name,
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=GRAPH_TIMEOUT,
        )
        if graph.returncode != 0 or not graph_path.is_file():
            detail = (graph.stderr or graph.stdout or "graph failed").strip()
            raise RuntimeError(detail or f"dnsviz graph exited {graph.returncode}")
        return wrap_analysis_page(name, graph_path.read_text(encoding="utf-8"))


def render_form(name: str = "www.demo", error: str | None = None) -> bytes:
    err_html = f'<p class="err">{html.escape(error)}</p>' if error else ""
    page = (
        FORM_PAGE.replace("{error}", err_html)
        .replace("{picker}", picker_html(name or "www.demo"))
        .replace("{picker_js}", PICKER_JS)
    )
    return page.encode("utf-8")


class Handler(BaseHTTPRequestHandler):
    server_version = "lab-dnsviz/1.0"

    def log_message(self, fmt: str, *args) -> None:
        print("%s - %s" % (self.address_string(), fmt % args), flush=True)

    def _send(self, code: int, body: bytes, content_type: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            self._send(200, render_form(), "text/html; charset=utf-8")
            return
        if parsed.path == "/healthz":
            self._send(200, b"ok\n", "text/plain; charset=utf-8")
            return
        if parsed.path == "/analyze":
            qs = parse_qs(parsed.query)
            name = chosen_analyze_name(qs) or "www.demo"
            self._analyze(name)
            return
        if parsed.path.startswith("/static/"):
            self._static(parsed.path)
            return
        self._send(404, b"not found\n", "text/plain; charset=utf-8")

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path != "/analyze":
            self._send(404, b"not found\n", "text/plain; charset=utf-8")
            return
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length > 4096:
            self._send(400, render_form(error="request too large"), "text/html; charset=utf-8")
            return
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        fields = parse_qs(raw, keep_blank_values=True)
        self._analyze(chosen_analyze_name(fields))

    def _analyze(self, raw_name: str) -> None:
        try:
            name = normalize_name(raw_name)
        except ValueError as exc:
            self._send(400, render_form(name=raw_name, error=str(exc)), "text/html; charset=utf-8")
            return
        if not _ANALYZE_LOCK.acquire(blocking=False):
            self._send(
                503,
                render_form(name=name, error="another analysis is running; try again"),
                "text/html; charset=utf-8",
            )
            return
        try:
            page = run_analysis(name)
        except subprocess.TimeoutExpired:
            self._send(
                504,
                render_form(name=name, error="analysis timed out"),
                "text/html; charset=utf-8",
            )
            return
        except Exception as exc:
            self._send(
                500,
                render_form(name=name, error=str(exc)),
                "text/html; charset=utf-8",
            )
            return
        finally:
            _ANALYZE_LOCK.release()
        self._send(200, page.encode("utf-8"), "text/html; charset=utf-8")

    def _static(self, path: str) -> None:
        rel = path[len("/static/") :]
        if ".." in rel or rel.startswith("/"):
            self._send(404, b"not found\n", "text/plain; charset=utf-8")
            return
        if not rel.startswith("dnsviz/"):
            self._send(404, b"not found\n", "text/plain; charset=utf-8")
            return
        base = share_path()
        target = (base / rel[len("dnsviz/") :]).resolve()
        try:
            target.relative_to(base.resolve())
        except ValueError:
            self._send(404, b"not found\n", "text/plain; charset=utf-8")
            return
        if not target.is_file():
            self._send(404, b"not found\n", "text/plain; charset=utf-8")
            return
        data = target.read_bytes()
        ctype = STATIC_TYPES.get(target.suffix.lower(), "application/octet-stream")
        self._send(200, data, ctype)


def main() -> None:
    host, _, port_s = LISTEN.rpartition(":")
    httpd = ThreadingHTTPServer((host or "0.0.0.0", int(port_s)), Handler)
    print(f"lab DNSViz listening on {LISTEN}", flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
