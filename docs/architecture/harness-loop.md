# NanoStrike — Engine Harness & Loop (BPMN)

![NanoStrike Engine Harness — six lanes and the continue/tick loop](img/nanostrike-engine-harness.jpeg)

This is the control flow of the NanoStrike engine: a single `step()` in
`src/engine.rs` advances exactly one BPMN node, and the autonomous **tick loop**
keeps dispatching operators + tools until coverage is reached, every operator is
burned, or the tick cap is hit. The six swimlanes match the lanes rendered in the
live UI (`web/app.js`).

- **Editable BPMN 2.0 file:** [`nanostrike-harness.bpmn`](nanostrike-harness.bpmn)
  — open or edit it in [bpmn.io](https://bpmn.io) (drag the file in) or Camunda
  Modeler. Regenerate from the engine model with
  [`gen_bpmn.py`](gen_bpmn.py) (`python3 docs/architecture/gen_bpmn.py`).
- The Mermaid diagram below renders inline on GitHub.

> The diagram is the authorized-testing process itself: scope + tier gates run
> **before** any tool touches a host, and findings are only ever promoted from
> real, sanitized tool output — never fabricated (see `CLAUDE.md`, RULE 0).

## The loop at a glance

```
Entry → recon → [ Context → Dispatch → LLM plan → select tool → SCOPE gate →
                  TIER/approval gate → execute adapter → sanitize → evidence →
                  adjudicate/disclose/report → update risk/OPSEC ] ⟲ repeat
              → converge → Emit report → Complete
```

The bracketed section is the **tick loop**: `GwDone` either loops back to
`ContextPack` to run another operator/tool combination, or exits to `EmitUi` when
the mission converges.

## Diagram

```mermaid
flowchart TD
  %% ---- Interfaces & Entry ----
  Entry(["Parse Request"])
  EmitUi["Emit Report"]
  Done(["Complete"])

  %% ---- Recon & Source ----
  GwSource{"Source staged?"}
  Whitebox["White-Box Ingest"]
  Blackbox["Black-Box Recon"]
  AttackGraph["Attack Graph"]

  %% ---- Mission Control ----
  CreateMission["Create Mission"]
  BuildTarget["Build Target"]
  ContextPack["Context Pack"]
  Dispatch["Dispatch Tick"]
  UpdateRisk["Update Risk / OPSEC"]
  GwBurn{"Risk > ceiling?"}
  BurnOp["Burn Operator"]
  GwDone{"Objectives met?"}

  %% ---- LLM Gateway ----
  LlmCall["safeLLMCall()"]
  GwLlmOk{"Planner valid?"}
  LlmFallback["Deterministic Fallback"]
  ParseJson["3-Tier Parse"]

  %% ---- Arsenal & Gates ----
  SelectTool["Select Tool"]
  GwScope{"In scope?"}
  ScopeDeny["SCOPE DENIED"]
  GwTier{"Tier-3?"}
  WaitApproval["Approval Gate"]
  GwApproved{"Approved?"}
  ExecTool["Execute Adapter<br/>(Docker arsenal)"]
  Sanitize["Sanitize Output"]

  %% ---- Evidence & Disclosure ----
  StoreEvidence["Store Evidence"]
  GwProven{"Tool-proven?"}
  Adjudicate["Adjudicate"]
  Disclosure["Disclosure + CVSS"]
  DraftReport["Draft Advisory"]

  Entry --> CreateMission --> BuildTarget --> GwSource
  GwSource -->|"source staged"| Whitebox --> AttackGraph
  GwSource -->|"no source"| Blackbox --> AttackGraph
  AttackGraph --> ContextPack --> Dispatch --> LlmCall --> GwLlmOk
  GwLlmOk -->|"valid >=10 chars"| ParseJson
  GwLlmOk -->|"degraded / no key"| LlmFallback --> ParseJson
  ParseJson --> SelectTool --> GwScope
  GwScope -->|"in scope"| GwTier
  GwScope -->|"out of scope"| ScopeDeny --> UpdateRisk
  GwTier -->|"Tier-3 + supervised"| WaitApproval --> GwApproved
  GwTier -->|"allowed / auto-approved"| ExecTool
  GwApproved -->|"still pending"| WaitApproval
  GwApproved -->|"approved"| ExecTool
  GwApproved -->|"denied"| UpdateRisk
  ExecTool -->|"executed / dry / covered"| Sanitize --> StoreEvidence --> GwProven
  GwProven -->|"tool-proven"| Adjudicate --> Disclosure --> DraftReport --> UpdateRisk
  GwProven -->|"no finding"| UpdateRisk
  UpdateRisk --> GwBurn
  GwBurn -->|"risk > ceiling"| BurnOp --> GwDone
  GwBurn -->|"within ceiling"| GwDone
  GwDone -->|"continue (tick loop)"| ContextPack
  GwDone -->|"converged / all burned / cap"| EmitUi --> Done

  classDef gate fill:#3a2a00,stroke:#fbbf24,color:#fde68a;
  classDef deny fill:#3a0d0d,stroke:#f87171,color:#fecaca;
  classDef exec fill:#0d2a3a,stroke:#38bdf8,color:#bae6fd;
  class GwSource,GwLlmOk,GwScope,GwTier,GwApproved,GwProven,GwBurn,GwDone gate;
  class ScopeDeny deny;
  class ExecTool exec;
```

## Lanes (swimlanes)

| Lane | Responsibility | Nodes |
|---|---|---|
| **Interfaces & Entry** | Request in, report out | Parse Request, Emit Report, Complete |
| **Mission Control** | Tick loop, risk/OPSEC, convergence | Create/Build, Context Pack, Dispatch, Update Risk, Burn Operator, the Risk & Objectives gateways |
| **LLM Gateway** | Planner call + graceful fallback | safeLLMCall(), Planner-valid gateway, Fallback, 3-Tier Parse |
| **Recon & Source** | Attack-surface discovery | Source gateway, White-/Black-box, Attack Graph |
| **Arsenal & Gates** | Scope + tier governance, execution | Select Tool, Scope/Tier/Approved gateways, Scope Deny, Approval Gate, Execute Adapter, Sanitize |
| **Evidence & Disclosure** | Proof → advisory | Store Evidence, Tool-proven gateway, Adjudicate, Disclosure+CVSS, Draft Advisory |

## Key governance points

- **`Execute Adapter`** parks the loop while a real Docker tool runs, then
  resumes at **`Sanitize`** when the result returns (`finish_exec`). In dry mode
  (no arsenal image / RoE), it traverses **without running a tool and without
  fabricating results**.
- **Scope gate** (`In scope?`) and **Tier gate** (`Tier-3?` → `Approval Gate`)
  are enforced before execution; out-of-scope hosts are denied and logged.
- **`Objectives met?`** is the loop's exit gateway: it either continues the tick
  loop (`Context Pack`) or converges to `Emit Report`.
