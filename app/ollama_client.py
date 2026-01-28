from __future__ import annotations

import subprocess
from typing import Any, Dict, Optional


class OllamaError(Exception):
    pass


def ollama_run(model: str, prompt: str, system: Optional[str] = None) -> Dict[str, Any]:
    """
    Most compatible Ollama invocation:
    - Uses `ollama run <model>` and writes the prompt to stdin.
    - Returns {"response": "..."}.
    """
    if system:
        prompt = f"[SYSTEM]\n{system}\n\n[USER]\n{prompt}\n"

    try:
        proc = subprocess.run(
            ["ollama", "run", model],
            input=prompt,
            text=True,
            capture_output=True,
            check=True,
        )
        return {"response": proc.stdout.strip()}
    except FileNotFoundError as e:
        raise OllamaError("Could not find `ollama` on PATH.") from e
    except subprocess.CalledProcessError as e:
        err = (e.stderr or "").strip()
        raise OllamaError(f"Ollama run failed: {err}") from e
