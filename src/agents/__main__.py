"""Entry point for `python -m src.agents`.

Running `python -m src.agents.orchestrator` directly triggers a Python
double-import warning, since `src/agents/__init__.py` already imports that
module for its public API. Invoking the package instead avoids it.
"""

from src.agents.orchestrator import main

if __name__ == "__main__":
    main()
