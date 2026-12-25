#!/usr/bin/env python3
"""Generate the NanoStrike engine-harness BPMN 2.0 file (with DI layout) from the
authoritative node/flow model that mirrors `src/engine.rs::step()`.

Run:  python3 docs/architecture/gen_bpmn.py
Out:  docs/architecture/nanostrike-harness.bpmn  (opens in https://bpmn.io / Camunda)

The lanes match `web/app.js` LANES; the sequence flows and gateway conditions
match the `transition()` match arms in `src/engine.rs`. Keep this in sync if the
engine's flow changes.
"""
import os

# lane index -> name (top to bottom), matching web/app.js LANES
LANES = [
    "Interfaces & Entry",
    "Mission Control",
    "LLM Gateway",
    "Recon & Source",
    "Arsenal & Gates",
    "Evidence & Disclosure",
]

# id: (label, kind, lane_index, column)  kind in {start,end,task,gw}
NODES = {
    "Entry":        ("Parse Request",        "start", 0, 0),
    "CreateMission":("Create Mission",       "task",  1, 1),
    "BuildTarget":  ("Build Target",         "task",  1, 2),
    "GwSource":     ("Source staged?",       "gw",    3, 3),
    "Whitebox":     ("White-Box Ingest",     "task",  3, 4),
    "Blackbox":     ("Black-Box Recon",      "task",  3, 5),
    "AttackGraph":  ("Attack Graph",         "task",  3, 6),
    "ContextPack":  ("Context Pack",         "task",  1, 7),
    "Dispatch":     ("Dispatch Tick",        "task",  1, 8),
    "LlmCall":      ("safeLLMCall()",        "task",  2, 9),
    "GwLlmOk":      ("Planner valid?",       "gw",    2, 10),
    "LlmFallback":  ("LLM Fallback",         "task",  2, 11),
    "ParseJson":    ("3-Tier Parse",         "task",  2, 12),
    "SelectTool":   ("Select Tool",          "task",  4, 13),
    "GwScope":      ("In scope?",            "gw",    4, 14),
    "GwTier":       ("Tier-3?",              "gw",    4, 15),
    "ScopeDeny":    ("SCOPE DENIED",         "task",  4, 16),
    "WaitApproval": ("Approval Gate",        "task",  4, 17),
    "GwApproved":   ("Approved?",            "gw",    4, 18),
    "ExecTool":     ("Execute Adapter",      "task",  4, 19),
    "Sanitize":     ("Sanitize Output",      "task",  4, 20),
    "StoreEvidence":("Store Evidence",       "task",  5, 21),
    "GwProven":     ("Tool-proven?",         "gw",    5, 22),
    "Adjudicate":   ("Adjudicate",           "task",  5, 23),
    "Disclosure":   ("Disclosure + CVSS",    "task",  5, 24),
    "DraftReport":  ("Draft Advisory",       "task",  5, 25),
    "UpdateRisk":   ("Update Risk",          "task",  1, 26),
    "GwBurn":       ("Risk > ceiling?",      "gw",    1, 27),
    "BurnOp":       ("Burn Operator",        "task",  1, 28),
    "GwDone":       ("Objectives met?",      "gw",    1, 29),
    "EmitUi":       ("Emit Report",          "task",  0, 30),
    "End":          ("Complete",             "end",   0, 31),
}

# (src, dst, label)  -- mirrors engine.rs transition() arms
EDGES = [
    ("Entry", "CreateMission", ""),
    ("CreateMission", "BuildTarget", ""),
    ("BuildTarget", "GwSource", ""),
    ("GwSource", "Whitebox", "source staged"),
    ("GwSource", "Blackbox", "no source"),
    ("Whitebox", "AttackGraph", ""),
    ("Blackbox", "AttackGraph", ""),
    ("AttackGraph", "ContextPack", ""),
    ("ContextPack", "Dispatch", ""),
    ("Dispatch", "LlmCall", ""),
    ("LlmCall", "GwLlmOk", ""),
    ("GwLlmOk", "ParseJson", "valid >=10 chars"),
    ("GwLlmOk", "LlmFallback", "degraded / no key"),
    ("LlmFallback", "ParseJson", ""),
    ("ParseJson", "SelectTool", ""),
    ("SelectTool", "GwScope", ""),
    ("GwScope", "GwTier", "in scope"),
    ("GwScope", "ScopeDeny", "out of scope"),
    ("ScopeDeny", "UpdateRisk", ""),
    ("GwTier", "WaitApproval", "Tier-3 + supervised"),
    ("GwTier", "ExecTool", "allowed / auto-approved"),
    ("WaitApproval", "GwApproved", ""),
    ("GwApproved", "WaitApproval", "still pending"),
    ("GwApproved", "ExecTool", "approved"),
    ("GwApproved", "UpdateRisk", "denied"),
    ("ExecTool", "Sanitize", "executed / dry / covered"),
    ("Sanitize", "StoreEvidence", ""),
    ("StoreEvidence", "GwProven", ""),
    ("GwProven", "Adjudicate", "tool-proven"),
    ("GwProven", "UpdateRisk", "no finding"),
    ("Adjudicate", "Disclosure", ""),
    ("Disclosure", "DraftReport", ""),
    ("DraftReport", "UpdateRisk", ""),
    ("UpdateRisk", "GwBurn", ""),
    ("GwBurn", "BurnOp", "risk > ceiling"),
    ("GwBurn", "GwDone", "within ceiling"),
    ("BurnOp", "GwDone", ""),
    ("GwDone", "EmitUi", "converged / all burned / cap"),
    ("GwDone", "ContextPack", "continue  (tick loop)"),
    ("EmitUi", "End", ""),
]

# ---- layout ---------------------------------------------------------------
COL_W, X0 = 150, 150
LANE_H, Y0 = 130, 90
POOL_X, LABEL_W = 40, 30
HALF = {"start": 18, "end": 18, "gw": 25, "task": 55}
HH = {"start": 18, "end": 18, "gw": 25, "task": 35}


def cx(col):
    return X0 + col * COL_W


def cy(lane):
    return Y0 + lane * LANE_H + LANE_H // 2


MAXCOL = max(c for *_, c in NODES.values())
POOL_W = cx(MAXCOL) + 120 - POOL_X
POOL_H = len(LANES) * LANE_H


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def main():
    L = []
    a = L.append
    a('<?xml version="1.0" encoding="UTF-8"?>')
    a('<bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" '
      'xmlns:bpmndi="http://www.omg.org/spec/BPMN/20100524/DI" '
      'xmlns:dc="http://www.omg.org/spec/DD/20100524/DC" '
      'xmlns:di="http://www.omg.org/spec/DD/20100524/DI" '
      'id="Definitions_NanoStrike" targetNamespace="http://nanostrike/harness">')

    # collaboration + participant (pool)
    a('  <bpmn:collaboration id="Collab_1">')
    a('    <bpmn:participant id="Participant_1" name="NanoStrike Engine Harness" processRef="Process_1" />')
    a('  </bpmn:collaboration>')

    # process + lanes
    a('  <bpmn:process id="Process_1" isExecutable="false">')
    a('    <bpmn:laneSet id="LaneSet_1">')
    for i, lane in enumerate(LANES):
        a(f'      <bpmn:lane id="Lane_{i}" name="{esc(lane)}">')
        for nid, (_, _, li, _) in NODES.items():
            if li == i:
                a(f'        <bpmn:flowNodeRef>{nid}</bpmn:flowNodeRef>')
        a('      </bpmn:lane>')
    a('    </bpmn:laneSet>')

    # flow nodes
    inc = {nid: [] for nid in NODES}
    out = {nid: [] for nid in NODES}
    for i, (s, d, _) in enumerate(EDGES):
        fid = f"Flow_{i}"
        out[s].append(fid)
        inc[d].append(fid)
    for nid, (label, kind, _, _) in NODES.items():
        io = "".join(f'<bpmn:incoming>{f}</bpmn:incoming>' for f in inc[nid]) + \
             "".join(f'<bpmn:outgoing>{f}</bpmn:outgoing>' for f in out[nid])
        if kind == "start":
            a(f'    <bpmn:startEvent id="{nid}" name="{esc(label)}">{io}</bpmn:startEvent>')
        elif kind == "end":
            a(f'    <bpmn:endEvent id="{nid}" name="{esc(label)}">{io}</bpmn:endEvent>')
        elif kind == "gw":
            a(f'    <bpmn:exclusiveGateway id="{nid}" name="{esc(label)}">{io}</bpmn:exclusiveGateway>')
        else:
            a(f'    <bpmn:task id="{nid}" name="{esc(label)}">{io}</bpmn:task>')
    # sequence flows
    for i, (s, d, lbl) in enumerate(EDGES):
        nm = f' name="{esc(lbl)}"' if lbl else ""
        a(f'    <bpmn:sequenceFlow id="Flow_{i}"{nm} sourceRef="{s}" targetRef="{d}" />')
    a('  </bpmn:process>')

    # ---- DI ----
    a('  <bpmndi:BPMNDiagram id="BPMNDiagram_1">')
    a('    <bpmndi:BPMNPlane id="BPMNPlane_1" bpmnElement="Collab_1">')
    # pool
    a(f'      <bpmndi:BPMNShape id="Participant_1_di" bpmnElement="Participant_1" isHorizontal="true">')
    a(f'        <dc:Bounds x="{POOL_X}" y="{Y0}" width="{POOL_W}" height="{POOL_H}" />')
    a('      </bpmndi:BPMNShape>')
    # lanes
    for i, _ in enumerate(LANES):
        a(f'      <bpmndi:BPMNShape id="Lane_{i}_di" bpmnElement="Lane_{i}" isHorizontal="true">')
        a(f'        <dc:Bounds x="{POOL_X + LABEL_W}" y="{Y0 + i*LANE_H}" width="{POOL_W - LABEL_W}" height="{LANE_H}" />')
        a('      </bpmndi:BPMNShape>')
    # nodes
    for nid, (label, kind, lane, col) in NODES.items():
        hw, hh = HALF[kind], HH[kind]
        x, y = cx(col) - hw, cy(lane) - hh
        a(f'      <bpmndi:BPMNShape id="{nid}_di" bpmnElement="{nid}">')
        a(f'        <dc:Bounds x="{x}" y="{y}" width="{hw*2}" height="{hh*2}" />')
        if kind in ("start", "end", "gw"):
            lx, ly = cx(col) - 40, cy(lane) + hh + 2
            a('        <bpmndi:BPMNLabel>')
            a(f'          <dc:Bounds x="{lx}" y="{ly}" width="80" height="27" />')
            a('        </bpmndi:BPMNLabel>')
        a('      </bpmndi:BPMNShape>')
    # edges
    for i, (s, d, _) in enumerate(EDGES):
        sl, sc = NODES[s][2], NODES[s][3]
        dl, dc = NODES[d][2], NODES[d][3]
        skh, dkh = HALF[NODES[s][1]], HALF[NODES[d][1]]
        if dc >= sc:
            x1, y1 = cx(sc) + skh, cy(sl)
            x2, y2 = cx(dc) - dkh, cy(dl)
        else:  # back edge
            x1, y1 = cx(sc) - skh, cy(sl)
            x2, y2 = cx(dc) + dkh, cy(dl)
        a(f'      <bpmndi:BPMNEdge id="Flow_{i}_di" bpmnElement="Flow_{i}">')
        a(f'        <di:waypoint x="{x1}" y="{y1}" />')
        a(f'        <di:waypoint x="{x2}" y="{y2}" />')
        a('      </bpmndi:BPMNEdge>')
    a('    </bpmndi:BPMNPlane>')
    a('  </bpmndi:BPMNDiagram>')
    a('</bpmn:definitions>')

    out_path = os.path.join(os.path.dirname(__file__), "nanostrike-harness.bpmn")
    with open(out_path, "w") as f:
        f.write("\n".join(L) + "\n")
    print(f"wrote {out_path}  ({len(NODES)} nodes, {len(EDGES)} flows, {len(LANES)} lanes)")


if __name__ == "__main__":
    main()
