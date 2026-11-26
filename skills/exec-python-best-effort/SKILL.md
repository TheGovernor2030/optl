---
name: exec-python-best-effort
description: Execute approved Python snippets with bounded subprocess resources and explicit loopback opt-in.
---

Always create and review a plan before execution.
Keep `allow_loopback` false unless the task explicitly requires a local Tap service.
Use bounded timeout, memory, output, and stdin limits.
Treat network and subprocess blocks as best-effort hardening, not an adversarial security boundary.
Inspect stdout, stderr, exit code, timeout state, and sandbox directory after execution.
